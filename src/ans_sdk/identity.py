"""ANS-0 control proofs for the two active Verified Identity profiles."""

import time
from typing import Any
from uuid import UUID

import rfc8785
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from ._crypto import b64url, decode_url, json_object, sign_es256, verify_es256
from .errors import InvalidInput, VerificationError
from .events import IdentityBadge, IdentityEvent
from .keys import RootKeys
from .models import IdentityChallenge
from .names import canonical_host
from .scitt import verify_receipt

IdentityKey = ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey | rsa.RSAPrivateKey


def _check_kid(kind: str, value: str, kid: str) -> None:
    if kind not in ("did:web", "did:key") or not value.startswith(kind + ":"):
        raise InvalidInput("unsupported DID profile")
    suffix = value[len(kind) + 1 :]
    if not suffix or not kid.startswith(value + "#") or kid == value + "#":
        raise InvalidInput("kid must be a fragment of this DID")
    if kind == "did:web":
        host, *parts = suffix.split(":")
        if (
            canonical_host(host) != host
            or any(c in suffix for c in "%@/#?\\")
            or any(p in ("", ".", "..") or not p.isprintable() or " " in p for p in parts)
        ):
            raise InvalidInput("invalid canonical did:web identifier")
    if kind == "did:key" and kid != f"{value}#{suffix}":
        raise InvalidInput("did:key requires the derived method id")


def _check_input(
    segment: str, kind: str, value: str, identity_id: str, ra_id: str, nonce: str | None = None
) -> None:
    raw = decode_url(segment)
    payload = json_object(raw)
    if nonce is None:
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or rfc8785.dumps(payload) != raw:
            raise VerificationError("expected canonical sealed proof input")
    if not ra_id or len(decode_url(nonce)) != 32:
        raise VerificationError("expected configured raId and 32-byte nonce")
    if payload != {
        "purpose": "ans:identity-proof:v1",
        "identifier": value,
        "identityId": identity_id,
        "scheme": kind,
        "nonce": nonce,
        "raId": ra_id,
    }:
        raise VerificationError("wrong identity, nonce, purpose or RA")


def sign_challenge(
    challenge: IdentityChallenge,
    *,
    ra_id: str,
    kid: str,
    key: IdentityKey,
    now: float | None = None,
) -> str:
    """Sign the exact segment served by the RA. Supply ra_id from trusted configuration."""
    _check_kid(challenge.kind, challenge.value, kid)
    if challenge.kind == "did:key" and _multikey(challenge.value[8:]) != key.public_key():
        raise InvalidInput("signing key differs from did:key")
    if challenge.status not in ("PENDING_CONTROL", "VERIFIED"):
        raise InvalidInput("identity cannot be proven in this state")
    if challenge.expires_at.tzinfo is None or challenge.expires_at.timestamp() <= (
        time.time() if now is None else now
    ):
        raise InvalidInput("expired or undated challenge")
    if not any(item.kid in (None, kid) for item in challenge.challenges):
        raise InvalidInput("kid not offered for this round")
    segment = challenge.challenges[0].signing_input
    if any(item.signing_input != segment for item in challenge.challenges):
        raise InvalidInput("inconsistent signing inputs")
    _check_input(
        segment, challenge.kind, challenge.value, str(challenge.identity_id), ra_id, challenge.nonce
    )
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
        alg = "ES256"
    elif isinstance(key, ed25519.Ed25519PrivateKey):
        alg = "EdDSA"
    elif isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048:
        alg = "RS256"
    else:
        raise InvalidInput("expected P-256, Ed25519 or RSA >= 2048 bits")
    protected = b64url(rfc8785.dumps({"alg": alg, "kid": kid}))
    message = f"{protected}.{segment}".encode("ascii")
    if isinstance(key, ec.EllipticCurvePrivateKey):
        signature = sign_es256(key, message)
    elif isinstance(key, ed25519.Ed25519PrivateKey):
        signature = key.sign(message)
    else:
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return f"{protected}.{segment}.{b64url(signature)}"


PublicKey = ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey | rsa.RSAPublicKey
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _multikey(value: str) -> PublicKey:
    if not isinstance(value, str) or not value.startswith("z") or not 3 < len(value) <= 1600:
        raise VerificationError("expected base58btc Multikey")
    try:
        number = 0
        for digit in value[1:]:
            number = number * 58 + _BASE58.index(digit)
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        if value[1] == "1":
            raise ValueError
        prefix, data = raw[:2], raw[2:]
        if prefix == b"\xed\x01":
            return ed25519.Ed25519PublicKey.from_public_bytes(data)
        if prefix == b"\x80\x24":
            return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
        if prefix == b"\x85\x24":
            key = serialization.load_der_public_key(data)
            if isinstance(key, rsa.RSAPublicKey) and 2048 <= key.key_size <= 8192:
                return key
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise VerificationError("invalid Multikey") from exc
    raise VerificationError("unsupported Multikey")


def _method_key(method: dict[str, Any]) -> PublicKey:
    if "publicKeyMultibase" in method and "publicKeyJwk" not in method:
        return _multikey(method["publicKeyMultibase"])
    jwk = method.get("publicKeyJwk")
    if (
        "publicKeyMultibase" in method
        or not isinstance(jwk, dict)
        or {"d", "p", "q", "dp", "dq", "qi", "oth", "k"} & jwk.keys()
    ):
        raise VerificationError("expected one public key representation")
    try:
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            return ed25519.Ed25519PublicKey.from_public_bytes(decode_url(jwk["x"]))
        if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
            x, y = decode_url(jwk["x"]), decode_url(jwk["y"])
            if len(x) == len(y) == 32:
                return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y)
        if jwk.get("kty") == "RSA":
            n, e = decode_url(jwk["n"]), decode_url(jwk["e"])
            if 2048 <= int.from_bytes(n, "big").bit_length() <= 8192 and len(e) <= 8:
                return rsa.RSAPublicNumbers(
                    int.from_bytes(e, "big"), int.from_bytes(n, "big")
                ).public_key()
    except (ValueError, KeyError, UnsupportedAlgorithm) as exc:
        raise VerificationError("invalid public JWK") from exc
    raise VerificationError("unsupported public JWK")


def _verify_signature(key: PublicKey, alg: str, message: bytes, signature: bytes) -> None:
    try:
        if isinstance(key, ec.EllipticCurvePublicKey) and alg == "ES256":
            verify_es256(key, message, signature)
        elif isinstance(key, ed25519.Ed25519PublicKey) and alg == "EdDSA":
            key.verify(signature, message)
        elif isinstance(key, rsa.RSAPublicKey) and alg == "RS256":
            key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise VerificationError("algorithm does not match sealed key")
    except InvalidSignature as exc:
        raise VerificationError("invalid operator signature") from exc


def _verify_proofs(event: IdentityEvent, ra_id: str | None) -> tuple[bytes, ...]:
    method_name = {"did:web": "did-web-sig", "did:key": "did-key-sig"}.get(event.kind)
    if (
        not method_name
        or ("proof_method" in event.model_fields_set and event.proof_method != method_name)
        or not event.verified_at
        or not event.provider_id
        or "ans_ids" in event.model_fields_set
        or not event.keys
        or len(event.keys) > 16
        or (event.kind == "did:key" and len(event.keys) != 1)
        or (ra_id and event.ra_id and event.ra_id != ra_id)
    ):
        raise VerificationError("invalid identity proof event")
    expected_ra = ra_id or event.ra_id
    if not expected_ra:
        raise VerificationError("a sealed or configured raId is required")
    methods = {}
    common = None
    for entry in event.keys:
        if len(entry.signed_proof) > 65536 or entry.signed_proof.count(".") != 2:
            raise VerificationError("invalid identity proof")
        protected, segment, signature = entry.signed_proof.split(".")
        header = json_object(decode_url(protected))
        method = entry.verification_method
        kid = header.get("kid")
        if (
            not isinstance(kid, str)
            or kid in methods
            or "crit" in header
            or header.get("b64", True) is not True
            or method.get("id") != kid
            or method.get("controller", event.value) != event.value
        ):
            raise VerificationError("invalid method binding or JOSE extension")
        try:
            _check_kid(event.kind, event.value, kid)
        except InvalidInput as exc:
            raise VerificationError("invalid DID key identifier") from exc
        if event.kind == "did:key" and method != {
            "id": kid,
            "type": "Multikey",
            "controller": event.value,
            "publicKeyMultibase": event.value[8:],
        }:
            raise VerificationError("method differs from did:key")
        if common is None:
            _check_input(segment, event.kind, event.value, str(event.identity_id), expected_ra)
            common = segment
        elif common != segment:
            raise VerificationError("identity proofs do not share one challenge")
        _verify_signature(
            _method_key(method),
            header.get("alg", ""),
            f"{protected}.{segment}".encode("ascii"),
            decode_url(signature),
        )
        methods[kid] = rfc8785.dumps(method)
    return tuple(sorted(methods.values()))


class IdentityVerifier:
    """One trusted identity stream. Retain observations across reads to remember revocation."""

    def __init__(self, identity_id: UUID | str, *, ra_id: str | None = None) -> None:
        self.identity_id = UUID(str(identity_id))
        self._ra_id = ra_id
        self._revoked = False
        self._proofs: dict[UUID, tuple[str, str, tuple[bytes, ...]]] = {}

    @property
    def revoked(self) -> bool:
        return self._revoked

    def observe_receipt(self, data: bytes, keys: RootKeys) -> None:
        receipt = verify_receipt(data, keys)
        payload = receipt.envelope.payload
        event = payload.producer.event
        if not isinstance(event, IdentityEvent):
            raise VerificationError("expected an identity receipt")
        self._observe(payload.log_id, event)

    def observe_trusted_entry(self, entry: IdentityBadge) -> None:
        """Record a badge or audit entry obtained directly from a configured HTTPS log."""
        if entry.schema_version != "V2":
            raise VerificationError("identity events require V2")
        self._observe(entry.payload.log_id, entry.payload.producer.event, entry.status)

    def _observe(self, log_id: UUID, event: IdentityEvent, status: str | None = None) -> None:
        if event.identity_id != self.identity_id:
            raise VerificationError("wrong identity stream")
        if event.event_type == "IDENTITY_REVOKED" or status == "REVOKED":
            self._revoked = True
            self._proofs.clear()
        elif event.event_type in ("IDENTITY_VERIFIED", "IDENTITY_UPDATED") and not self._revoked:
            try:
                methods = _verify_proofs(event, self._ra_id)
            except (ValueError, RecursionError) as exc:
                raise VerificationError("invalid identity proof encoding") from exc
            self._proofs[log_id] = event.kind, event.value, methods
        elif event.event_type in ("IDENTITY_LINKED", "IDENTITY_UNLINKED") and not event.ans_ids:
            raise VerificationError("missing linked agents")

    def verify_badge(self, badge: IdentityBadge) -> tuple[dict[str, Any], ...]:
        """Bind operator proofs to a current trusted TL view, returning the proven methods."""
        self.observe_trusted_entry(badge)
        if self._revoked or badge.status != "VERIFIED":
            raise VerificationError("identity revoked or not verified")
        if badge.keys_log_id not in self._proofs or not badge.keys:
            raise VerificationError("missing proof event for keysLogId")
        event = badge.payload.producer.event
        if event.event_type in ("IDENTITY_VERIFIED", "IDENTITY_UPDATED") and (
            badge.keys_log_id != badge.payload.log_id
        ):
            raise VerificationError("current keysLogId differs from the latest proof event")
        try:
            methods = tuple(sorted(rfc8785.dumps(key) for key in badge.keys))
        except (ValueError, RecursionError) as exc:
            raise VerificationError("invalid verification methods") from exc
        if self._proofs[badge.keys_log_id] != (event.kind, event.value, methods):
            raise VerificationError("current keys differ from proven methods")
        return badge.keys
