"""ANS-6 §4.5 root-key parsing and additive trust snapshots."""

import hashlib
import logging
import re
from dataclasses import dataclass

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ._crypto import decode_standard
from .errors import UnknownKey, VerificationError


@dataclass(frozen=True, slots=True)
class LogKey:
    name: str
    kid: bytes
    key: ec.EllipticCurvePublicKey


def parse_key(line: str) -> LogKey:
    parts = line.split("+", 2)
    if len(parts) != 3 or not re.fullmatch(r"[a-fA-F0-9]{8}", parts[1]):
        raise VerificationError("invalid C2SP verifier line")
    name, hash_hex, encoded = parts
    if not name or not name.isprintable() or any(c.isspace() for c in name):
        raise VerificationError("invalid TL signer name")
    spki = decode_standard(encoded).removeprefix(b"\x02")
    kid = hashlib.sha256(spki).digest()[:4]
    if kid != bytes.fromhex(hash_hex):
        raise VerificationError("TL key hash disagrees with SPKI")
    try:
        key = serialization.load_der_public_key(spki)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise VerificationError("invalid public key") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise VerificationError("TL requires an ECDSA P-256 key")
    if (
        key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        != spki
    ):
        raise VerificationError("expected SPKI DER")
    return LogKey(name, kid, key)


class RootKeys:
    """Trust only lines pinned by the operator or read from a configured HTTPS log."""

    def __init__(self, text: str, *, expected_name: str | None = None) -> None:
        self._keys: dict[bytes, LogKey] = {}
        self._expected = expected_name
        self.merge(text)

    def get(self, kid: bytes) -> LogKey:
        try:
            return self._keys[kid]
        except KeyError as exc:
            raise UnknownKey(kid) from exc

    def merge(self, text: str) -> None:
        """Install a complete refresh atomically, preserving prior keys on failure."""
        updated = self._keys.copy()
        lines = text.splitlines()
        if not lines:
            raise VerificationError("empty root key set")
        for line in lines:
            entry = parse_key(line)
            if entry.kid in updated and updated[entry.kid] != entry:
                logging.getLogger(__name__).warning(
                    "discarding conflicting TL kid %s", entry.kid.hex()
                )
                continue
            if self._expected is not None and entry.name != self._expected:
                raise VerificationError("unexpected TL signer name")
            updated[entry.kid] = entry
        self._keys = updated
