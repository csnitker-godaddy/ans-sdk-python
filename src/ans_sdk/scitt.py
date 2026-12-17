"""Offline ANS-6 receipt and liveness verification. No DNS, HTTP or producer keys."""

import hashlib
import io
import math
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any
from uuid import UUID

import cbor2
import rfc8785

from ._crypto import json_object, verify_es256
from .errors import ExpiredToken, InactiveAgent, InvalidInput, MalformedReceipt, VerificationError
from .events import AgentEvent, CertEvidence, Envelope, IdentityEvent
from .keys import LogKey, RootKeys
from .names import ANSName

MAX_RECEIPT = 512 * 1024
MAX_TOKEN = 64 * 1024
TOKEN_TYPE = "application/ans-status-token+cbor"
LIVE = frozenset(("ACTIVE", "WARNING", "DEPRECATED"))
_FINGERPRINT = re.compile(r"SHA256:[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class Receipt:
    """The TL signed the leaf. The computed root needs a matching signed checkpoint."""

    issuer: str
    kid: bytes
    tree_size: int
    leaf_index: int
    computed_root: bytes
    leaf: bytes
    envelope: Envelope[AgentEvent] | Envelope[IdentityEvent]


@dataclass(frozen=True, slots=True)
class StatusToken:
    issuer: str
    kid: bytes
    agent_id: UUID
    name: ANSName
    status: str
    iat: int
    exp: int
    valid_identity_certs: tuple[CertEvidence, ...]
    valid_server_certs: tuple[CertEvidence, ...]
    metadata_hashes: Mapping[str, str]


def _decode(data: bytes) -> Any:
    stream = io.BytesIO(data)
    try:
        decoded = cbor2.CBORDecoder(
            stream, read_size=1, max_depth=24, allow_duplicate_keys=False, allow_indefinite=False
        ).decode()
    except (cbor2.CBORError, ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise VerificationError("invalid CBOR") from exc
    if stream.read(1):
        raise VerificationError("trailing CBOR")
    return decoded


def _labels(value: Any) -> Mapping[int, Any]:
    if not isinstance(value, Mapping) or any(type(k) is not int for k in value):
        raise VerificationError("expected an integer-labelled CBOR map")
    return value


def _signed(
    data: bytes, keys: RootKeys, *, receipt: bool
) -> tuple[LogKey, bytes, Mapping[int, Any]]:
    if not data or len(data) > (MAX_RECEIPT if receipt else MAX_TOKEN):
        raise VerificationError("invalid artifact size")
    try:
        obj = _decode(data)
        if (
            not isinstance(obj, cbor2.CBORTag)
            or obj.tag != 18
            or not isinstance(obj.value, (list, tuple))
            or len(obj.value) != 4
        ):
            raise VerificationError("expected tagged COSE_Sign1")
        raw, unprotected, payload, signature = obj.value
        if not all(isinstance(v, bytes) for v in (raw, payload, signature)):
            raise VerificationError("expected attached byte strings")
        protected = _labels(_decode(raw))
    except VerificationError as exc:
        if receipt:
            raise MalformedReceipt("malformed COSE receipt") from exc
        raise
    unsigned = _labels(unprotected)
    if 2 in protected or set(unsigned) & (set(protected) | {1, 2, 3, 4, 15, 395}):
        raise VerificationError("ambiguous or unsupported COSE header")
    kid = protected.get(4)
    if (
        type(protected.get(1)) is not int
        or protected[1] != -7
        or not isinstance(kid, bytes)
        or len(kid) != 4
    ):
        raise VerificationError("expected ES256 and a four-byte kid")
    if receipt:
        if type(protected.get(395)) is not int or protected[395] != 1:
            raise VerificationError("receipt requires RFC 9162 VDS")
    elif protected.get(3) != TOKEN_TYPE:
        raise VerificationError("wrong status-token content type")
    signer = keys.get(kid)
    verify_es256(signer.key, cbor2.dumps(["Signature1", raw, b"", payload]), signature)
    if 15 in protected:
        claims = _labels(protected[15])
        if 1 in claims and claims[1] != signer.name:
            raise VerificationError("issuer disagrees with signing key")
        if 6 in claims and type(claims[6]) is not int:
            raise VerificationError("invalid CWT iat")
    return signer, payload, unsigned


def inclusion_root(leaf: bytes, index: int, size: int, path: Sequence[bytes]) -> bytes:
    """RFC 9162 §2.1.3.2. Input is the full canonical, signed envelope."""
    if type(size) is not int or type(index) is not int or not 0 <= index < size < 2**64:
        raise VerificationError("invalid proof tree size or leaf index")
    node, last = index, size - 1
    root = hashlib.sha256(b"\x00" + leaf).digest()
    for sibling in path:
        if not last or not isinstance(sibling, bytes) or len(sibling) != 32:
            raise VerificationError("invalid or excessive proof sibling")
        if node & 1 or node == last:
            root = hashlib.sha256(b"\x01" + sibling + root).digest()
            while node and not node & 1:
                node >>= 1
                last >>= 1
        else:
            root = hashlib.sha256(b"\x01" + root + sibling).digest()
        node >>= 1
        last >>= 1
    if last:
        raise VerificationError("incomplete inclusion path")
    return root


def verify_receipt(data: bytes, keys: RootKeys) -> Receipt:
    """Verify a historical agent or identity leaf. This alone conveys no liveness."""
    signer, leaf, unsigned = _signed(data, keys, receipt=True)
    raw = json_object(leaf)
    try:
        if rfc8785.dumps(raw) != leaf:
            raise VerificationError("receipt leaf is not JCS canonical")
        event = raw["payload"]["producer"]["event"]
        envelope: Envelope[AgentEvent] | Envelope[IdentityEvent]
        if "identityId" in event:
            envelope = Envelope[IdentityEvent].model_validate_json(leaf, strict=True, by_name=False)
            if envelope.schema_version != "V2" or "ansId" in event:
                raise VerificationError("invalid identity receipt")
        else:
            envelope = Envelope[AgentEvent].model_validate_json(leaf, strict=True, by_name=False)
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise VerificationError("invalid sealed envelope") from exc
    proof = _labels(unsigned.get(396))
    size, index, path = proof.get(-1), proof.get(-2), proof.get(-3)
    if (
        not isinstance(size, int)
        or not isinstance(index, int)
        or not isinstance(path, (list, tuple))
    ):
        raise VerificationError("invalid receipt inclusion proof")
    # The advisory root at -4 is unsigned and never participates in authentication.
    root = inclusion_root(leaf, index, size, path)
    return Receipt(signer.name, signer.kid, size, index, root, leaf, envelope)


def _certs(entries: Any) -> tuple[CertEvidence, ...]:
    if not isinstance(entries, list):
        raise VerificationError("expected status-token certificate array")
    result = []
    for entry in entries:
        fields = _labels(entry)
        fp, kind = fields.get(1), fields.get(2)
        if isinstance(fp, bytes):
            fp = "SHA256:" + fp.hex()
        if not isinstance(fp, str) or not _FINGERPRINT.fullmatch(fp) or not isinstance(kind, str):
            raise VerificationError("invalid status-token certificate")
        result.append(CertEvidence(fingerprint=fp, type=kind))
    return tuple(result)


def verify_status_token(
    data: bytes, keys: RootKeys, *, now: float | None = None, skew: int = 0
) -> StatusToken:
    """Check the signature, validity window and current status at a Unix instant."""
    if not 0 <= skew <= 600:
        raise InvalidInput("status skew must be within 0..600 seconds")
    clock = time.time() if now is None else now
    if not math.isfinite(clock):
        raise InvalidInput("invalid time")
    signer, payload, _ = _signed(data, keys, receipt=False)
    fields = _labels(_decode(payload))
    iat, exp, status = fields.get(3), fields.get(4), fields.get(2)
    if (
        type(iat) is not int
        or type(exp) is not int
        or not -(2**63) <= iat <= exp < 2**63
        or iat > clock + skew
    ):
        raise VerificationError("invalid status-token time window")
    if not isinstance(status, str) or status not in LIVE:
        raise InactiveAgent("registration is not live")
    if clock > exp + skew:
        raise ExpiredToken("status token expired")
    if not isinstance(fields.get(1), str) or not isinstance(fields.get(5), str):
        raise VerificationError("missing agent identifier or name")
    try:
        agent_id, name = UUID(fields[1]), ANSName.parse(fields[5])
    except ValueError as exc:
        raise VerificationError("invalid agent identifier or name") from exc
    metadata = fields.get(8, {})
    if not isinstance(metadata, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and _FINGERPRINT.fullmatch(v)
        for k, v in metadata.items()
    ):
        raise VerificationError("invalid metadata hashes")
    return StatusToken(
        signer.name,
        signer.kid,
        agent_id,
        name,
        status,
        iat,
        exp,
        _certs(fields.get(6, [])),
        _certs(fields.get(7, [])),
        MappingProxyType(metadata),
    )
