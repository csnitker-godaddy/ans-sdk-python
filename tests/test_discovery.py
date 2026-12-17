import base64
import hashlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import dns.asyncresolver
import dns.flags
import dns.rdata
import dns.resolver
import pytest
from artifacts import CALLEE, CALLER, KEYS, NOW, binary, certificate, token_with
from cryptography.hazmat.primitives import serialization

from ans_sdk import ANSName, verify_status_token
from ans_sdk.discovery import (
    Answer,
    DNSResolver,
    Kind,
    badge_records,
    discover,
    discover_metadata,
    parse_svcb,
    parse_txt,
    verify_tlsa,
)
from ans_sdk.errors import DiscoveryError, DNSError, VerificationError
from ans_sdk.events import AgentEvent

HOST = "agent.example.com"
NAME = ANSName(HOST, "1.2.3")
TXT = "v=ans1; version=v1.2.3; p=a2a; mode=direct; url=https://agent.example.com/a2a"
SVCB = '1 . alpn="a2a" port="443" key65400="https://agent.example.com/.well-known/card" key65402=a2a key65409=card'
BADGE = "v=ans-badge1; version=v1.2.3; url=https://log.example/v1/agents/550e8400-e29b-41d4-a716-446655440000"
ABSENT = Answer((), "indeterminate")
VECTORS = Path(__file__).parent / "vectors/spec-v0.1/discovery.json"


class Stub:
    def __init__(self, *answers: Answer | DNSError) -> None:
        self.answers = iter(answers)
        self.queries: list[tuple[str, str]] = []

    async def query(self, owner: str, kind: Kind) -> Answer:
        self.queries.append((owner, kind))
        answer = next(self.answers)
        if isinstance(answer, DNSError):
            raise answer
        return answer


@pytest.mark.parametrize("case", json.loads(VECTORS.read_text()), ids=lambda c: c["id"])
def test_discovery_vectors(case: dict[str, Any]) -> None:
    data, expected = case["input"], case["expected"]
    parse = parse_svcb if data["type"] == "SVCB" else parse_txt
    if not expected["valid"]:
        with pytest.raises((ValueError, VerificationError)):
            parse(data["host"], data["value"])
    else:
        result = parse(data["host"], data["value"])
        assert result.port == expected["port"]
        assert result.protocol == expected["protocol"]
        assert result.version == expected["version"]


async def test_svcb_first_alias_and_txt_coexistence() -> None:
    stub = Stub(Answer(("invalid", SVCB), "secure"))
    (endpoint,) = await discover(NAME, stub)
    assert stub.queries == [(HOST, "SVCB")]
    assert endpoint.metadata_url == f"https://{HOST}/.well-known/card"
    assert endpoint.well_known == "card" and endpoint.version is None
    for primary in (ABSENT, Answer((SVCB, "0 alias.example."), "secure")):
        stub = Stub(primary, Answer((TXT, TXT.replace("1.2.3", "2.0.0")), "unsigned"))
        (endpoint,) = await discover(NAME, stub, allow_unsigned=True)
        assert endpoint.url == f"https://{HOST}/a2a"
        assert stub.queries == [(HOST, "SVCB"), (f"_ans.{HOST}", "TXT")]
    assert await discover(NAME, Stub(ABSENT, ABSENT)) == ()


async def test_no_profile_downgrade_on_error() -> None:
    for failure in (DNSError("SERVFAIL"), Answer((SVCB,), "bogus"), Answer((SVCB,), "unsigned")):
        stub = Stub(failure)
        with pytest.raises(DNSError):
            await discover(NAME, stub)
        assert len(stub.queries) == 1


async def test_metadata_digest_and_log_fallback() -> None:
    card = b'{"capabilities":[]}'
    digest = hashlib.sha256(card).digest()
    value = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    primary = Answer((SVCB + f" key65401={value}",), "secure")
    event = AgentEvent.model_validate(
        {
            "ansId": "550e8400-e29b-41d4-a716-446655440000",
            "ansName": str(NAME),
            "agent": {"host": HOST, "version": "v1.2.3"},
            "eventType": "AGENT_REGISTERED",
            "timestamp": "2026-11-01T10:00:00Z",
            "raId": "ra",
            "attestations": {"metadataHashes": {"A2A": "SHA256:" + digest.hex()}},
        }
    )

    async def fetch(url: str) -> bytes:
        assert url in (f"https://{HOST}/.well-known/card", f"https://{HOST}/a2a")
        return card

    async def tampered(url: str) -> bytes:
        return b"different"

    async def down(url: str) -> bytes:
        raise TimeoutError

    verified = await discover_metadata(NAME, "A2A", Stub(primary), fetch=fetch, event=event)
    assert verified.document == card and verified.source == "ANS_DNSAID"
    result = await discover_metadata(
        NAME, "A2A", Stub(ABSENT, Answer((TXT,), "secure")), fetch=fetch
    )
    assert result.document == card and result.source == "ANS_TXT"
    for stub, loader in [
        (Stub(primary, ABSENT), tampered),
        (Stub(primary, ABSENT), down),
        (Stub(DNSError("timeout")), fetch),
        (Stub(ABSENT, ABSENT), fetch),
    ]:
        result = await discover_metadata(NAME, "A2A", stub, fetch=loader, event=event)
        assert result.source == "TL" and result.event == event and result.document is None
    with pytest.raises(DiscoveryError):
        await discover_metadata(NAME, "A2A", Stub(ABSENT, ABSENT), fetch=fetch)
    with pytest.raises(VerificationError):
        await discover_metadata(ANSName(HOST, "2.0.0"), "A2A", Stub(), fetch=fetch, event=event)


async def test_metadata_checks_token_event_and_dns() -> None:
    event = AgentEvent.model_validate(CALLER["badge"]["payload"]["producer"]["event"])
    token = verify_status_token(binary(CALLER, "statusToken"), KEYS, now=NOW)
    digest = base64.urlsafe_b64encode(hashlib.sha256(b"{}").digest()).decode().rstrip("=")
    primary = Answer((SVCB + f" key65401={digest}",), "secure")

    async def card(url: str) -> bytes:
        return b"{}"

    result = await discover_metadata(
        NAME, "A2A", Stub(primary), fetch=card, token=token, event=event
    )
    assert result.document == b"{}"
    other = verify_status_token(token_with({8: {"A2A": "SHA256:" + "0" * 64}}), KEYS, now=NOW)
    with pytest.raises(DiscoveryError):
        await discover_metadata(NAME, "A2A", Stub(primary, ABSENT), fetch=card, token=other)
    with pytest.raises(VerificationError, match="disagree"):
        await discover_metadata(NAME, "A2A", Stub(), fetch=card, token=other, event=event)
    wrong = verify_status_token(
        token_with({1: str(event.ans_id).replace("55", "44")}), KEYS, now=NOW
    )
    with pytest.raises(VerificationError, match="another registration"):
        await discover_metadata(NAME, "A2A", Stub(), fetch=card, token=wrong, event=event)


async def test_badge_selection() -> None:
    stub = Stub(
        Answer(
            (BADGE.replace("1.2.3", "1.2.4"), BADGE.replace(" version=v1.2.3;", ""), BADGE),
            "unsigned",
        )
    )
    (record,) = await badge_records(HOST, stub, version=NAME.version)
    assert record.version == "1.2.3"
    assert stub.queries == [(f"_ans-badge.{HOST}", "TXT")]
    with pytest.raises(DiscoveryError):
        await badge_records(HOST, Stub(ABSENT))
    with pytest.raises(DNSError):
        await badge_records(HOST, Stub(DNSError("SERVFAIL")))


async def test_no_unchecked_txt_after_svcb_digest_failure() -> None:
    expected = hashlib.sha256(b"card").digest()
    encoded = base64.urlsafe_b64encode(expected).decode().rstrip("=")
    primary = Answer((SVCB + " key65401=" + encoded,), "secure")
    secondary = Answer((TXT,), "secure")

    async def wrong(url: str) -> bytes:
        return b"bad"

    async def secondary_ok(url: str) -> bytes:
        return b"card" if url.endswith("/a2a") else b"bad"

    with pytest.raises(DiscoveryError):
        await discover_metadata(NAME, "A2A", Stub(primary, secondary), fetch=wrong)
    fallback = await discover_metadata(NAME, "A2A", Stub(primary, secondary), fetch=secondary_ok)
    assert fallback.source == "ANS_TXT" and fallback.document == b"card"
    assert parse_txt(HOST, TXT + ";key=value").url == "https://agent.example.com/a2a;key=value"


async def test_async_dns_wire_and_ad(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = dns.asyncresolver.Resolver(configure=False)
    answer = MagicMock()
    answer.response.flags = dns.flags.AD
    answer.__iter__.return_value = [dns.rdata.from_text("IN", "TXT", f'"{TXT[:20]}" "{TXT[20:]}"')]
    mock = AsyncMock(return_value=answer)
    monkeypatch.setattr(raw, "resolve", mock)
    owner = "_ans." + HOST
    assert await DNSResolver(resolver=raw).query(owner, "TXT") == Answer((TXT,), "indeterminate")
    resolver = DNSResolver(resolver=raw, trust_ad=True)
    assert await resolver.query(owner, "TXT") == Answer((TXT,), "secure")
    mock.assert_awaited_with(owner + ".", "TXT", search=False)
    answer.response.flags = 0
    answer.__iter__.return_value = [dns.rdata.from_text("IN", "SVCB", SVCB, relativize=False)]
    (endpoint,) = await discover(NAME, resolver, allow_unsigned=True)
    assert endpoint.protocol == "A2A" and endpoint.port == 443
    mock.side_effect = dns.resolver.NXDOMAIN
    assert not (await resolver.query(owner, "TXT")).records
    mock.side_effect = dns.resolver.NoNameservers
    with pytest.raises(DNSError):
        await resolver.query(owner, "TXT")


def test_dane_same_record_selector_and_rotation() -> None:
    leaf = certificate(CALLEE, "serverCertificate")
    cert = hashlib.sha256(binary(CALLEE, "serverCertificate")).hexdigest()
    key = hashlib.sha256(
        leaf.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()
    for rr in ("3 0 1 " + cert, "3 1 1 " + key.upper()):
        assert verify_tlsa(Answer(("3 1 1 " + "0" * 64, rr), "secure"), leaf)
        assert not verify_tlsa(Answer((rr,), "unsigned"), leaf)
        assert not verify_tlsa(Answer((rr,), "bogus"), leaf)
    with pytest.raises(VerificationError):
        verify_tlsa(Answer(("3 0 1 " + key, "3 1 1 " + cert), "secure"), leaf)
