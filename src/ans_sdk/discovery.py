"""ANS-3 discovery. DNS locates candidates. ANS-6 authenticates peers separately."""

import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Literal, Protocol
from urllib.parse import unquote, urlsplit

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.name
import dns.rdata
import dns.resolver
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.SVCB import SVCB
from dns.rdtypes.svcbbase import ALPNParam, GenericParam, MandatoryParam, PortParam

from ._crypto import decode_url
from .errors import DiscoveryError, DNSError, InvalidInput, TransportError, VerificationError
from .events import AgentEvent
from .models import DiscoveryProfile, validate_metadata_url
from .models import Protocol as AgentProtocol
from .names import ANSName, canonical_host, validate_version
from .scitt import StatusToken

Kind = Literal["SVCB", "TXT", "TLSA"]
_SVCB: dict[str, AgentProtocol] = {"mcp": "MCP", "a2a": "A2A", "x-http": "HTTP-API"}
_TXT: dict[str, AgentProtocol] = {"mcp": "MCP", "a2a": "A2A", "http-api": "HTTP-API"}


@dataclass(frozen=True, slots=True)
class Answer:
    records: tuple[str, ...]
    security: Literal["secure", "unsigned", "bogus", "indeterminate"]


class Resolver(Protocol):
    async def query(self, owner: str, kind: Kind) -> Answer:
        """Return an empty answer for NXDOMAIN/NODATA. Raise DNSError on lookup failure."""
        ...


class DNSResolver:
    """Async stub. Only enable trust_ad over a trusted path to a validating resolver."""

    def __init__(
        self, *, trust_ad: bool = False, resolver: dns.asyncresolver.Resolver | None = None
    ) -> None:
        self._resolver = resolver or dns.asyncresolver.Resolver()
        self._trust_ad = trust_ad
        if resolver is None and trust_ad:
            self._resolver.flags = dns.flags.RD | dns.flags.AD

    async def query(self, owner: str, kind: Kind) -> Answer:
        try:
            answer = await self._resolver.resolve(owner + ".", kind, search=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return Answer((), "indeterminate")
        except dns.exception.DNSException as exc:
            raise DNSError(f"{kind} lookup failed for {owner}") from exc
        records = []
        for row in answer:
            if isinstance(row, TXT):
                try:
                    records.append(b"".join(row.strings).decode("utf-8"))
                except UnicodeError:
                    continue
            else:
                records.append(row.to_text())
        if self._trust_ad:
            return Answer(
                tuple(records), "secure" if answer.response.flags & dns.flags.AD else "unsigned"
            )
        return Answer(tuple(records), "indeterminate")


@dataclass(frozen=True, slots=True)
class Endpoint:
    profile: DiscoveryProfile
    protocol: AgentProtocol
    port: int
    version: str | None = None
    url: str | None = None
    metadata_url: str | None = None
    metadata_sha256: bytes | None = None
    well_known: str | None = None


@dataclass(frozen=True, slots=True)
class BadgeRecord:
    version: str
    url: str


def _fields(text: str, tag: str) -> dict[str, str]:
    fields = {}
    # The fifth and final ANS_TXT field is the verbatim URL, including path parameters.
    for part in text.split(";", 4 if tag == "ans1" else -1):
        key, sep, value = part.strip().partition("=")
        if not sep or not value or key in fields:
            raise InvalidInput("missing or duplicate TXT field")
        fields[key] = value
    if (
        fields.get("v") != tag
        or not fields.get("url")
        or not fields.get("version", "").startswith("v")
    ):
        raise InvalidInput("invalid versioned ANS record")
    validate_version(fields["version"][1:])
    return fields


def parse_badge_record(text: str) -> BadgeRecord:
    """Parse a pointer. Trust is checked against configured TL origins before fetching."""
    fields = _fields(text, "ans-badge1")
    return BadgeRecord(fields["version"][1:], fields["url"])


def parse_txt(host: str, text: str) -> Endpoint:
    fields = _fields(text, "ans1")
    if fields.get("mode") != "direct" or fields.get("p") not in _TXT:
        raise InvalidInput("invalid direct endpoint")
    if any(c.isspace() or c == "\\" for c in fields["url"]):
        raise InvalidInput("invalid endpoint URL")
    url = urlsplit(fields["url"])
    if (
        url.scheme not in ("https", "http", "wss", "ws")
        or url.username is not None
        or url.hostname != canonical_host(host)
        or url.port == 0
    ):
        raise InvalidInput("invalid endpoint authority")
    return Endpoint(
        "ANS_TXT",
        _TXT[fields["p"]],
        url.port or (443 if url.scheme in ("https", "wss") else 80),
        version=fields["version"][1:],
        url=fields["url"],
    )


def _private(row: SVCB, key: int) -> str | None:
    if key not in row.params:
        return None
    param = row.params[key]
    if not isinstance(param, GenericParam) or not param.value:
        raise InvalidInput(f"invalid key{key}")
    return bytes(param.value).decode("ascii")


def _service(host: str, row: SVCB) -> Endpoint:
    if row.priority != 1 or row.target != dns.name.root:
        raise InvalidInput("ANS_DNSAID requires 1 .")
    mandatory = row.params.get(0)
    if isinstance(mandatory, MandatoryParam) and set(mandatory.keys) - {
        1,
        3,
        65400,
        65401,
        65402,
        65409,
    }:
        raise InvalidInput("unsupported mandatory SvcParam")
    token = _private(row, 65402)
    alpn, port = row.params.get(1), row.params.get(3)
    if (
        token not in _SVCB
        or not isinstance(alpn, ALPNParam)
        or tuple(alpn.ids) != (token.encode(),)
        or not isinstance(port, PortParam)
        or not port.port
    ):
        raise InvalidInput("invalid bap, alpn or port")
    cap, suffix = _private(row, 65400), _private(row, 65409)
    if cap:
        validate_metadata_url(cap)
    if suffix:
        url = urlsplit(cap or "")
        if (
            not url.hostname
            or url.hostname.rstrip(".") != host
            or "/" in suffix
            or unquote(url.path) != f"/.well-known/{suffix}"
            or suffix in (".", "..")
        ):
            raise InvalidInput("well-known suffix disagrees with capability URL")
    encoded = _private(row, 65401)
    digest = decode_url(encoded) if encoded else None
    if digest is not None and len(digest) != 32:
        raise InvalidInput("invalid cap-sha256")
    return Endpoint(
        "ANS_DNSAID",
        _SVCB[token],
        port.port,
        metadata_url=cap,
        metadata_sha256=digest,
        well_known=suffix,
    )


def _row(text: str) -> SVCB:
    try:
        row = dns.rdata.from_text("IN", "SVCB", text, relativize=False)
    except dns.exception.DNSException as exc:
        raise InvalidInput("invalid SVCB syntax") from exc
    if not isinstance(row, SVCB):
        raise InvalidInput("expected SVCB")
    return row


def parse_svcb(host: str, text: str) -> Endpoint:
    return _service(canonical_host(host), _row(text))


def _endpoints(name: ANSName, kind: Kind, records: tuple[str, ...]) -> tuple[Endpoint, ...]:
    found = []
    for text in records:
        try:
            if kind == "SVCB":
                row = _row(text)
                if row.priority == 0:  # RFC 9460 AliasMode suppresses the entire service set.
                    return ()
                found.append(_service(name.host, row))
            else:
                endpoint = parse_txt(name.host, text)
                if endpoint.version == name.version:
                    found.append(endpoint)
        except (ValueError, VerificationError):
            continue
    return tuple(found)


async def _candidates(
    name: ANSName, resolver: Resolver, allow_unsigned: bool
) -> AsyncIterator[tuple[Endpoint, ...]]:
    queries: tuple[tuple[Kind, str], ...] = (("SVCB", name.host), ("TXT", f"_ans.{name.host}"))
    for kind, owner in queries:
        answer = await resolver.query(owner, kind)
        if answer.security == "bogus":
            raise DNSError("bogus DNSSEC answer")
        if not answer.records:
            continue
        if answer.security != "secure" and not (allow_unsigned and answer.security == "unsigned"):
            raise DNSError(f"unacceptable DNSSEC state: {answer.security}")
        endpoints = _endpoints(name, kind, answer.records)
        if endpoints:
            yield endpoints


async def discover(
    name: ANSName, resolver: Resolver, *, allow_unsigned: bool = False
) -> tuple[Endpoint, ...]:
    """Return the first usable DNS profile. SVCB hints are host-wide, never version proof."""
    async for endpoints in _candidates(name, resolver, allow_unsigned):
        return endpoints
    return ()


@dataclass(frozen=True, slots=True)
class Metadata:
    source: Literal["ANS_DNSAID", "ANS_TXT", "TL"]
    document: bytes | None = None
    event: AgentEvent | None = None


async def discover_metadata(
    name: ANSName,
    protocol: AgentProtocol,
    resolver: Resolver,
    *,
    fetch: Callable[[str], Awaitable[bytes]],
    event: AgentEvent | None = None,
    token: StatusToken | None = None,
    allow_unsigned: bool = False,
) -> Metadata:
    """Follow ANS-3 §3.1. Supply a trusted event and/or a freshly verified status token."""
    if event is not None and event.name != name:
        raise VerificationError("metadata event belongs to another ANSName")
    hashes = event.attestations.metadata_hashes if event and event.attestations else None
    expected = hashes.get(protocol) if hashes else None
    if token is not None:
        if token.name != name or (event is not None and token.agent_id != event.ans_id):
            raise VerificationError("status token belongs to another registration")
        signed = token.metadata_hashes.get(protocol)
        if signed is not None and expected is not None and signed != expected:
            raise VerificationError("status token and event disagree on metadata hash")
        expected = signed or expected
    dns_hashes: set[bytes] = set()
    try:
        async for endpoints in _candidates(name, resolver, allow_unsigned):
            dns_hashes.update(
                e.metadata_sha256
                for e in endpoints
                if e.protocol == protocol and e.metadata_sha256 is not None
            )
            for endpoint in endpoints:
                url = endpoint.metadata_url or endpoint.url
                if not url or endpoint.protocol != protocol:
                    continue
                try:
                    document = await fetch(url)
                except (OSError, TransportError):
                    continue
                digest = hashlib.sha256(document).digest()
                if endpoint.metadata_sha256 is not None and digest != endpoint.metadata_sha256:
                    continue
                if dns_hashes and digest not in dns_hashes:
                    continue
                if expected is not None and expected != f"SHA256:{digest.hex()}":
                    continue
                return Metadata(endpoint.profile, document=document)
    except DNSError:
        if event is None:
            raise
    if event is not None:
        return Metadata("TL", event=event)
    raise DiscoveryError("no reachable verified metadata or prior TL event")


async def badge_records(
    host: str, resolver: Resolver, *, version: str | None = None
) -> tuple[BadgeRecord, ...]:
    """Filter before fetching. No versionless or legacy pointers are used."""
    if version is not None:
        validate_version(version)
    answer = await resolver.query(f"_ans-badge.{canonical_host(host)}", "TXT")
    if answer.security == "bogus":
        raise DNSError("bogus badge RRset")
    records = []
    for text in answer.records:
        try:
            record = parse_badge_record(text)
        except ValueError:
            continue
        if version is None or record.version == version:
            records.append(record)
    if not records:
        raise DiscoveryError("no matching _ans-badge record")
    return tuple(records)


def verify_tlsa(answer: Answer, certificate: x509.Certificate) -> bool:
    """Optional ANS-6 §5.3 pin check. False means no usable, secure RRset."""
    if answer.security != "secure" or not answer.records:
        return False
    der = serialization.Encoding.DER
    material = (
        certificate.public_bytes(der),
        certificate.public_key().public_bytes(der, serialization.PublicFormat.SubjectPublicKeyInfo),
    )
    for record in answer.records:
        parts = record.split(maxsplit=3)
        if len(parts) != 4 or parts[0] != "3" or parts[1] not in ("0", "1") or parts[2] != "1":
            continue
        if hashlib.sha256(material[int(parts[1])]).hexdigest() == "".join(parts[3].split()).lower():
            return True
    raise VerificationError("no matching secure TLSA pin")
