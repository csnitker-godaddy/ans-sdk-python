"""Single-valued security headers on requests and responses (ANS-6 §4.6)."""

import base64
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from ._crypto import decode_standard
from .errors import VerificationError
from .scitt import MAX_RECEIPT, MAX_TOKEN

Headers = Mapping[str, str] | Iterable[tuple[str, str] | tuple[bytes, bytes]]
MAX_PROOF = 8192
_LIMITS = {
    "authorization": 16384,
    "dpop": MAX_PROOF,
    "x-scitt-receipt": (MAX_RECEIPT + 2) // 3 * 4,
    "x-ans-status-token": (MAX_TOKEN + 2) // 3 * 4,
}


def security_headers(headers: Headers) -> dict[str, str]:
    """Pass original header pairs. A framework that discards duplicates loses this signal."""
    values = {}
    for key, value in headers.items() if isinstance(headers, Mapping) else headers:
        try:
            name = (key.decode("ascii") if isinstance(key, bytes) else key).lower()
            if name not in _LIMITS:
                continue
            if name in values:
                raise VerificationError(f"duplicate {name}")
            if not value or len(value) > _LIMITS[name]:
                raise VerificationError(f"invalid {name} size")
            text = value.decode("ascii") if isinstance(value, bytes) else value
        except UnicodeError as exc:
            raise VerificationError("non-ASCII security header") from exc
        if not text.isascii() or not text.isprintable() or "," in text:
            raise VerificationError(f"invalid or combined {name}")
        values[name] = text
    return values


@dataclass(frozen=True, slots=True)
class Artifacts:
    receipt: bytes
    status_token: bytes

    def __post_init__(self) -> None:
        if not 0 < len(self.receipt) <= MAX_RECEIPT or not 0 < len(self.status_token) <= MAX_TOKEN:
            raise VerificationError("empty or oversized SCITT headers")

    def headers(self) -> dict[str, str]:
        return {
            "X-SCITT-Receipt": base64.b64encode(self.receipt).decode("ascii"),
            "X-ANS-Status-Token": base64.b64encode(self.status_token).decode("ascii"),
        }

    @classmethod
    def from_headers(cls, headers: Headers) -> "Artifacts":
        return _artifacts(security_headers(headers))


def _artifacts(values: Mapping[str, str]) -> Artifacts:
    try:
        return Artifacts(
            decode_standard(values["x-scitt-receipt"]),
            decode_standard(values["x-ans-status-token"]),
        )
    except KeyError as exc:
        raise VerificationError("receipt and status token required") from exc
