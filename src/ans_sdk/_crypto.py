"""Shared, strict encodings for signed ANS artifacts."""

import base64
import json
from typing import Any, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .errors import VerificationError


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_url(value: str) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise VerificationError("expected unpadded base64url")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except ValueError as exc:
        raise VerificationError("invalid base64url") from exc
    if b64url(raw) != value:
        raise VerificationError("noncanonical base64url")
    return raw


def decode_standard(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise VerificationError("expected standard base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise VerificationError("invalid standard base64") from exc
    if base64.b64encode(raw).decode() != value:
        raise VerificationError("noncanonical standard base64")
    return raw


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise VerificationError("duplicate JSON member")
    return obj


def _nonfinite(value: str) -> NoReturn:
    raise VerificationError("invalid JSON number")


def json_object(data: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite)
    except (ValueError, RecursionError) as exc:
        raise VerificationError("invalid JSON") from exc
    if not isinstance(obj, dict):
        raise VerificationError("expected JSON object")
    return obj


def sign_es256(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    if not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("ES256 requires a P-256 key")
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_es256(key: ec.EllipticCurvePublicKey, data: bytes, signature: bytes) -> None:
    if not isinstance(key.curve, ec.SECP256R1) or len(signature) != 64:
        raise VerificationError("invalid ES256 key or signature length")
    der = utils.encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    try:
        key.verify(der, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise VerificationError("invalid ES256 signature") from exc
