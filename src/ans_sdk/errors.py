"""Errors raised at the SDK boundary."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import DNSVerificationFailure


class ANSError(Exception):
    """Base class for protocol, transport and authentication failures."""


class InvalidInput(ANSError, ValueError):
    """An ANS name, certificate or option is invalid."""


class TransportError(ANSError):
    """The transport could not complete a request."""


class ProtocolError(ANSError):
    """An endpoint returned an unexpected response."""


class APIError(ANSError):
    """An RA or TL returned an unsuccessful HTTP status."""

    def __init__(
        self, status_code: int, body: dict[str, object], retry_after: str | None = None
    ) -> None:
        self.status_code = status_code
        self.body = body
        self.code = body.get("code")
        self.retry_after = retry_after
        message = body.get("message") or body.get("detail") or body.get("title") or "request failed"
        code = f" {self.code}" if self.code else ""
        super().__init__(f"HTTP {status_code}{code} {message}")


class DNSVerificationError(APIError):
    """The RA found missing or incorrect DNS records during activation."""

    def __init__(self, error: APIError, details: "DNSVerificationFailure") -> None:
        super().__init__(error.status_code, error.body, error.retry_after)
        self.missing_records = details.missing_records
        self.incorrect_records = details.incorrect_records

    def __str__(self) -> str:
        return (
            f"HTTP {self.status_code} DNS verification failed "
            f"({len(self.missing_records)} missing, {len(self.incorrect_records)} incorrect)"
        )


class Gone(APIError):
    """The current status token cannot be used, even when previously cached."""


class VerificationError(ANSError):
    """Peer evidence failed verification."""


class DiscoveryError(ANSError):
    """No usable discovery evidence for this host or version."""


class DNSError(DiscoveryError):
    """A DNS lookup failed, distinct from a negative answer."""


class UnknownKey(VerificationError):
    """A COSE key identifier was not in the trusted key set."""

    def __init__(self, kid: bytes) -> None:
        self.kid = kid
        super().__init__(f"unknown TL key {kid.hex()}")


class ExpiredToken(VerificationError):
    """The signed liveness assertion is stale."""


class InactiveAgent(VerificationError):
    """The TL does not report a usable status."""


class MalformedReceipt(VerificationError):
    """The received artifact is not a decodable COSE receipt."""


class FingerprintMismatch(VerificationError):
    """The presented certificate is absent from the current trusted evidence."""


class ReplayError(VerificationError):
    """Proof replay, capacity exhaustion or an unavailable replay store."""
