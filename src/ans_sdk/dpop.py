"""ANS-6 Method B. Verification always includes signed TL evidence and replay protection."""

import asyncio
import base64
import hashlib
import hmac
import math
import re
import secrets
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import rfc8785
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ._crypto import b64url, decode_standard, decode_url, json_object, sign_es256, verify_es256
from .errors import FingerprintMismatch, InvalidInput, ReplayError, VerificationError
from .headers import MAX_PROOF, Headers, _artifacts, security_headers
from .keys import RootKeys
from .names import ANSName
from .replay import ReplayStore
from .scitt import StatusToken
from .verify import PeerIdentity, check_validity, fingerprint, verify_artifacts


def normalize_htu(url: str) -> str:
    """Preserve the external path byte-for-byte, including escapes and dot segments."""
    if not url.isascii() or not url.isprintable() or " " in url or "\\" in url:
        raise InvalidInput("expected an ASCII, percent-encoded HTTP URL")
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError as exc:
        raise InvalidInput("invalid target URL") from exc
    if (
        parts.scheme not in ("http", "https")
        or not host
        or parts.username is not None
        or port == 0
        or parts.netloc.endswith(":")
        or "%" in host
    ):
        raise InvalidInput("invalid HTTP authority")
    authority = f"[{host}]" if ":" in host else host
    default = 443 if parts.scheme == "https" else 80
    if port is not None and port != default:
        authority += f":{port}"
    return f"{parts.scheme}://{authority}{parts.path or '/'}"


def _trusted_authority(authority: str) -> str:
    if any(c in authority for c in "/?#"):
        raise InvalidInput("configure authorities as host[:port]")
    return urlsplit(normalize_htu(f"https://{authority}")).netloc


def _public(key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    if not isinstance(key.curve, ec.SECP256R1):
        raise InvalidInput("Method B requires P-256")
    point = key.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url(point.x.to_bytes(32, "big")),
        "y": b64url(point.y.to_bytes(32, "big")),
    }


def _sha256(data: bytes) -> str:
    return b64url(hashlib.sha256(data).digest())


def _ath(token: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", token):
        raise InvalidInput("invalid DPoP access token")
    return _sha256(token.encode("ascii"))


def _uri_name(cert: x509.Certificate) -> ANSName:
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = sans.get_values_for_type(x509.UniformResourceIdentifier)
        if len(uris) != 1:
            raise ValueError
        return ANSName.parse(uris[0])
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
        raise VerificationError("expected one ANS identity URI SAN") from exc


def _bind_dpop(certificate: x509.Certificate, token: StatusToken) -> str:
    """Bind the proof leaf to a verified, current token under ANS-6 §7.5."""
    fp = fingerprint(certificate)
    if not any(entry.fingerprint == fp for entry in token.valid_identity_certs):
        raise FingerprintMismatch("DPoP certificate absent from status token")
    if _uri_name(certificate) != token.name:
        raise VerificationError("DPoP URI SAN differs from full token name")
    return fp


class DPoPSigner:
    """Mint one fresh ES256 proof per request, using the exact transmitted content."""

    def __init__(self, key: ec.EllipticCurvePrivateKey, certificate: x509.Certificate) -> None:
        if (
            not isinstance(key, ec.EllipticCurvePrivateKey)
            or certificate.public_key() != key.public_key()
        ):
            raise InvalidInput("identity certificate and P-256 key must match")
        self._key = key
        self.certificate = certificate
        self.name = _uri_name(certificate)
        jwk = _public(key.public_key())
        self.thumbprint = _sha256(rfc8785.dumps(jwk))
        leaf = base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode()
        self._header = b64url(
            rfc8785.dumps({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk, "x5c": [leaf]})
        )

    def sign(
        self,
        method: str,
        url: str,
        *,
        content: bytes = b"",
        access_token: str | None = None,
        now: float | None = None,
    ) -> str:
        htu = normalize_htu(url)
        if not htu.startswith("https://"):
            raise InvalidInput("Method B requires HTTPS")
        issued = int(time.time() if now is None else now)
        check_validity(self.certificate, issued)
        claims: dict[str, str | int] = {
            "htm": method,
            "htu": htu,
            "iat": issued,
            "jti": secrets.token_hex(16),
            "ans_profile": 1,
            "ans_content_digest": _sha256(content),
        }
        if access_token is not None:
            claims["ath"] = _ath(access_token)
        message = f"{self._header}.{b64url(rfc8785.dumps(claims))}"
        proof = f"{message}.{b64url(sign_es256(self._key, message.encode('ascii')))}"
        if len(proof) > MAX_PROOF:
            raise InvalidInput("DPoP proof exceeds 8 KiB")
        return proof


@dataclass(frozen=True, slots=True)
class DPoPIdentity(PeerIdentity):
    """Validate the OAuth token separately and compare its cnf.jkt to thumbprint."""

    thumbprint: str
    access_token: str | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class _Proof:
    certificate: x509.Certificate
    thumbprint: str
    issued: int
    jti: bytes
    digest: bytes
    access_token: str | None


def _proof(values: dict[str, str], method: str, htu: str, now: int, skew: int) -> _Proof:
    parts = values.get("dpop", "").split(".")
    if len(parts) != 3 or not all(parts):
        raise VerificationError("expected compact DPoP JWS")
    protected, payload, signature = parts
    header = json_object(decode_url(protected))
    if set(header) != {"typ", "alg", "jwk", "x5c"}:
        raise VerificationError("expected only typ, alg, jwk and x5c in protected header")
    if header["typ"] != "dpop+jwt" or header["alg"] != "ES256":
        raise VerificationError("expected dpop+jwt ES256")
    jwk, chain = header["jwk"], header["x5c"]
    if (
        not isinstance(jwk, dict)
        or set(jwk) != {"kty", "crv", "x", "y"}
        or jwk["kty"] != "EC"
        or jwk["crv"] != "P-256"
        or len(decode_url(jwk["x"])) != 32
        or len(decode_url(jwk["y"])) != 32
    ):
        raise VerificationError("expected bare public P-256 jwk")
    if not isinstance(chain, list) or len(chain) != 1:
        raise VerificationError("x5c must contain exactly one leaf")
    claims = json_object(decode_url(payload))
    profile = claims.get("ans_profile", 1)
    if type(profile) is not int or profile != 1:
        raise VerificationError("invalid or unsupported ans_profile")
    digest = decode_url(claims.get("ans_content_digest", ""))
    if len(digest) != 32:
        raise VerificationError("invalid ans_content_digest")
    try:
        cert = x509.load_der_x509_certificate(decode_standard(chain[0]))
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise VerificationError("invalid x5c certificate") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise VerificationError("x5c requires P-256")
    check_validity(cert, now, skew=skew)
    if jwk != _public(key):
        raise VerificationError("jwk does not match x5c")
    verify_es256(key, f"{protected}.{payload}".encode("ascii"), decode_url(signature))
    if claims.get("htm") != method:
        raise VerificationError("htm mismatch")
    if claims.get("htu") != htu:
        raise VerificationError("htu mismatch")
    token = None
    if "authorization" in values:
        scheme, _, token = values["authorization"].partition(" ")
        if scheme.lower() != "dpop" or not token:
            raise VerificationError("expected Authorization: DPoP <token>")
        try:
            expected = _ath(token)
        except InvalidInput as exc:
            raise VerificationError("invalid access token") from exc
        if claims.get("ath") != expected:
            raise VerificationError("missing or mismatched ath")
    elif "ath" in claims:
        raise VerificationError("ath without access token")
    issued = claims.get("iat")
    if type(issued) is not int or abs(now - issued) > skew:
        raise VerificationError("invalid or stale iat")
    raw_id = claims.get("jti")
    if not isinstance(raw_id, str) or not raw_id:
        raise VerificationError("missing jti")
    try:
        jti = raw_id.encode("utf-8")
    except UnicodeError as exc:
        raise VerificationError("invalid jti") from exc
    if len(jti) > 128:
        raise VerificationError("jti exceeds 128 bytes")
    return _Proof(cert, _sha256(rfc8785.dumps(jwk)), issued, jti, digest, token)


class DPoPVerifier:
    """A long-lived callee verifier. No status-only mode or online fallback."""

    def __init__(
        self,
        keys: RootKeys,
        *,
        trusted_authorities: Collection[str],
        replay: ReplayStore,
        clock: Callable[[], float] = time.time,
        skew: int = 120,
        max_content_bytes: int = 8 * 1024 * 1024,
        replay_timeout: float = 1.0,
    ) -> None:
        if not trusted_authorities or isinstance(trusted_authorities, str) or replay is None:
            raise InvalidInput("trusted authorities and replay store required")
        if (
            type(skew) is not int
            or skew < 0
            or type(max_content_bytes) is not int
            or max_content_bytes < 0
            or not math.isfinite(replay_timeout)
            or replay_timeout <= 0
        ):
            raise InvalidInput("invalid skew or bounds")
        self._trusted = frozenset(_trusted_authority(a) for a in trusted_authorities)
        self._keys = keys
        self._replay = replay
        self._clock = clock
        self._skew = skew
        self._max_content = max_content_bytes
        self._timeout = replay_timeout

    async def verify(
        self, method: str, url: str, headers: Headers, *, content: bytes
    ) -> DPoPIdentity:
        """Supply de-framed, still-coded content explicitly, including b"" for empty requests."""
        values = security_headers(headers)
        try:
            htu = normalize_htu(url)
        except InvalidInput as exc:
            raise VerificationError("invalid request URL") from exc
        if not htu.startswith("https://") or urlsplit(htu).netloc not in self._trusted:
            raise VerificationError("untrusted request authority")
        now = int(self._clock())
        proof = _proof(values, method, htu, now, self._skew)
        evidence = verify_artifacts(_artifacts(values), self._keys, now=now)
        token = evidence.token
        fp = _bind_dpop(proof.certificate, token)
        if len(content) > self._max_content:
            raise VerificationError("request content exceeds limit")
        if not hmac.compare_digest(proof.digest, hashlib.sha256(content).digest()):
            raise VerificationError("ans_content_digest mismatch")
        try:
            async with asyncio.timeout(self._timeout):
                accepted = await self._replay.consume(
                    hashlib.sha256(proof.jti).digest(),
                    expires_at=proof.issued + self._skew + 5,
                    now=now,
                )
        except ReplayError:
            raise
        except Exception as exc:
            raise ReplayError("replay store unavailable") from exc
        if accepted is not True:
            raise ReplayError("proof already used")
        return DPoPIdentity(
            token.name, token.agent_id, token.status, fp, proof.thumbprint, proof.access_token
        )
