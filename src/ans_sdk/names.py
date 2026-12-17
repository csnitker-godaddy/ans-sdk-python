"""ANS-2 versioned names. Wire versions are bare except in URIs and DNS."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Address

from .errors import InvalidInput

_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")


def canonical_host(host: str) -> str:
    """Require an ASCII DNS host (use IDNA A-labels for internationalized names)."""
    if len(host) > 253 or "." not in host or not all(_LABEL.fullmatch(s) for s in host.split(".")):
        raise InvalidInput("expected an RFC 1123 FQDN without a trailing dot")
    try:
        IPv4Address(host)
    except ValueError:
        return host.lower()
    raise InvalidInput("the agent host must be a DNS name")


def validate_version(version: str) -> str:
    if not _VERSION.fullmatch(version):
        raise InvalidInput("expected bare numeric major.minor.patch")
    return version


@dataclass(frozen=True, slots=True)
class ANSName:
    host: str
    version: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "host", canonical_host(self.host))
        validate_version(self.version)

    @classmethod
    def parse(cls, value: str) -> "ANSName":
        if not value.startswith("ans://v"):
            raise InvalidInput("expected ans://v<version>.<host>")
        parts = value[7:].split(".", 3)
        if len(parts) != 4:
            raise InvalidInput("missing version or host")
        return cls(parts[3], ".".join(parts[:3]))

    def __str__(self) -> str:
        return f"ans://v{self.version}.{self.host}"
