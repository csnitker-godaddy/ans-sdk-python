"""Offline certificate bindings. TLS or DPoP supplies proof of private-key possession."""

import time
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .certificates import check_server_name, identity_name
from .errors import FingerprintMismatch, InactiveAgent, VerificationError
from .events import AgentEvent, Badge, CertEvidence
from .headers import Artifacts
from .keys import RootKeys
from .names import ANSName, canonical_host
from .scitt import LIVE, Receipt, StatusToken, verify_receipt, verify_status_token

_LIVE_EVENTS = {"AGENT_REGISTERED", "AGENT_RENEWED", "AGENT_DEPRECATED", "AGENT_UPDATED"}


@dataclass(frozen=True, slots=True)
class PeerIdentity:
    name: ANSName
    agent_id: UUID
    status: str
    fingerprint: str


@dataclass(frozen=True, slots=True)
class Evidence:
    receipt: Receipt
    token: StatusToken
    skew: int = 0


def verify_artifacts(
    artifacts: Artifacts, keys: RootKeys, *, now: float | None = None, skew: int = 0
) -> Evidence:
    """Authenticate the two TL statements, without yet checking peer possession."""
    token = verify_status_token(artifacts.status_token, keys, now=now, skew=skew)
    receipt = verify_receipt(artifacts.receipt, keys)
    return _pair(receipt, token, skew)


def _agent_event(receipt: Receipt) -> AgentEvent:
    event = receipt.envelope.payload.producer.event
    if not isinstance(event, AgentEvent) or event.event_type not in _LIVE_EVENTS:
        raise VerificationError("expected an agent receipt without revocation")
    return event


def _pair(receipt: Receipt, token: StatusToken, skew: int) -> Evidence:
    event = _agent_event(receipt)
    if receipt.issuer != token.issuer or event.name != token.name or event.ans_id != token.agent_id:
        raise VerificationError("receipt and token disagree on log, agent or version")
    return Evidence(receipt, token, skew)


def fingerprint(cert: x509.Certificate) -> str:
    return "SHA256:" + cert.fingerprint(hashes.SHA256()).hex()


def check_validity(cert: x509.Certificate, now: float, *, skew: int = 0) -> None:
    if (
        not cert.not_valid_before_utc.timestamp() - skew
        <= now
        <= cert.not_valid_after_utc.timestamp() + skew
    ):
        raise VerificationError("certificate outside validity window")


def _expiration(date: str) -> float:
    try:
        value = datetime.fromisoformat(date)
        if value.tzinfo is None:
            raise ValueError
        return value.timestamp()
    except (ValueError, OverflowError) as exc:
        raise VerificationError("invalid evidence expiry") from exc


def _badge_certs(badge: Badge, *, identity: bool, now: float) -> tuple[CertEvidence, ...]:
    event = badge.payload.producer.event
    if badge.status not in LIVE or event.event_type not in _LIVE_EVENTS:
        raise InactiveAgent("badge is not live")
    if event.event_type == "AGENT_RENEWED" and event.renewal_status not in (None, "SUCCESS"):
        raise VerificationError("ineligible renewal snapshot")
    if event.expires_at is not None and now > _expiration(event.expires_at):
        raise InactiveAgent("expired badge snapshot")
    if event.attestations is None:
        raise VerificationError("missing certificate evidence")
    attestations = event.attestations
    server = attestations.certificates(badge.schema_version, identity=False)
    client = attestations.certificates(badge.schema_version, identity=True)
    if not server:
        raise VerificationError("missing server certificate group")
    for group in (server, client):
        if group and all(
            cert.not_after is not None and now > _expiration(cert.not_after) for cert in group
        ):
            raise InactiveAgent("a required certificate group has expired")
    return client if identity else server


def _bind(
    certificate: x509.Certificate,
    evidence: Evidence | Badge,
    *,
    expected: ANSName | None,
    host: str,
    identity: bool,
    now: float,
) -> PeerIdentity:
    check_validity(certificate, now)
    if isinstance(evidence, Badge):
        event = evidence.payload.producer.event
        name, agent_id, status = event.name, event.ans_id, evidence.status
        certs = _badge_certs(evidence, identity=identity, now=now)
    else:
        token = evidence.token
        if not token.iat - evidence.skew <= now <= token.exp + evidence.skew:
            raise VerificationError("status token outside validity window")
        name, agent_id, status = token.name, token.agent_id, token.status
        certs = token.valid_identity_certs if identity else token.valid_server_certs
    if name.host != host or (expected and name != expected):
        raise VerificationError("agent host or version mismatch")
    fp = fingerprint(certificate)
    if not any(
        c.fingerprint == fp and (c.not_after is None or now <= _expiration(c.not_after))
        for c in certs
    ):
        raise FingerprintMismatch("no current certificate fingerprint match")
    return PeerIdentity(name, agent_id, status, fp)


def bind_server(
    certificate: x509.Certificate,
    evidence: Evidence | Badge,
    *,
    host: str,
    version: str | None = None,
    now: float | None = None,
) -> PeerIdentity:
    """Bind the actual PKIX-validated TLS server leaf to the host the caller dialed."""
    host = canonical_host(host)
    try:
        check_server_name(certificate, host)
    except ValueError as exc:
        raise VerificationError("certificate does not cover dialed host") from exc
    return _bind(
        certificate,
        evidence,
        expected=ANSName(host, version) if version is not None else None,
        host=host,
        identity=False,
        now=time.time() if now is None else now,
    )


def bind_mtls(
    certificate: x509.Certificate, evidence: Evidence | Badge, *, now: float | None = None
) -> PeerIdentity:
    """Bind the client leaf from a completed, Private-CA-validated mTLS handshake."""
    try:
        name = identity_name(certificate)
    except ValueError as exc:
        raise VerificationError("invalid identity certificate") from exc
    return _bind(
        certificate,
        evidence,
        expected=name,
        host=name.host,
        identity=True,
        now=time.time() if now is None else now,
    )
