"""ANS-6 TLS peer authentication with optional trusted-log badge lookup."""

import ssl
import time
from collections.abc import Callable, Sequence

from cryptography import x509

from ._crypto import decode_standard
from .certificates import identity_name
from .discovery import BadgeRecord, Resolver, badge_records
from .errors import ANSError, FingerprintMismatch, InvalidInput, MalformedReceipt, VerificationError
from .events import Badge
from .headers import Headers, security_headers
from .keys import RootKeys
from .log import LogClient
from .names import canonical_host
from .scitt import verify_receipt, verify_status_token
from .verify import Evidence, PeerIdentity, _agent_event, _pair, bind_mtls, bind_server, fingerprint

TLSSession = ssl.SSLObject | ssl.SSLSocket


def _leaf(session: TLSSession, *, host: str | None = None) -> x509.Certificate:
    """Capture the leaf on the verified connection carrying the application bytes."""
    if not isinstance(session, (ssl.SSLObject, ssl.SSLSocket)) or (
        session.context.verify_mode != ssl.CERT_REQUIRED or session.server_side != (host is None)
    ):
        raise VerificationError("expected a peer-verified TLS session for this role")
    if host is not None and (
        not session.context.check_hostname or (session.server_hostname or "").lower() != host
    ):
        raise VerificationError("TLS hostname verification required for the dialed host")
    try:
        der = session.getpeercert(binary_form=True)
        if not der or session.version() is None:
            raise VerificationError("completed TLS handshake and peer certificate required")
        return x509.load_der_x509_certificate(der)
    except (ValueError, OSError) as exc:
        raise VerificationError("unable to read verified TLS leaf") from exc


class PeerVerifier:
    """Authenticate the opposite end of a live TLS session. Authorization is application policy."""

    def __init__(
        self,
        keys: RootKeys | None,
        *,
        resolver: Resolver | None = None,
        logs: Sequence[LogClient] = (),
        clock: Callable[[], float] = time.time,
        skew: int = 0,
    ) -> None:
        if keys is None and not logs:
            raise InvalidInput("configure trusted root keys or log origins")
        if bool(logs) != (resolver is not None):
            raise InvalidInput("badge verification requires both a resolver and trusted logs")
        if not 0 <= skew <= 600:
            raise InvalidInput("invalid status-token skew")
        self._keys = keys
        self._logs = tuple(logs)
        self._resolver = resolver
        self.clock = clock
        self._skew = skew

    async def verify_callee(
        self, session: TLSSession, host: str, headers: Headers, *, version: str | None = None
    ) -> PeerIdentity:
        """Verify a server on an existing verified connection before accepting its data."""
        host = canonical_host(host)
        return await self._authenticate(_leaf(session, host=host), host, version, headers)

    async def verify_mtls(self, session: TLSSession, headers: Headers) -> PeerIdentity:
        """Call before processing a request on a Private-CA-validated mTLS connection."""
        cert = _leaf(session)
        try:
            name = identity_name(cert)
        except InvalidInput as exc:
            raise VerificationError("invalid mTLS identity") from exc
        return await self._authenticate(cert, name.host, name.version, headers, caller=True)

    async def _authenticate(
        self,
        cert: x509.Certificate,
        host: str,
        version: str | None,
        headers: Headers,
        *,
        caller: bool = False,
    ) -> PeerIdentity:
        def bind(evidence: Badge | Evidence) -> PeerIdentity:
            if caller:
                return bind_mtls(cert, evidence, now=self.clock())
            return bind_server(cert, evidence, host=host, version=version, now=self.clock())

        values = security_headers(headers)
        if "dpop" in values:
            if caller:
                raise VerificationError("a DPoP request requires Method B verification")
            raise VerificationError("DPoP is a request-only header")
        if self._keys is None:
            if "x-ans-status-token" in values or "x-scitt-receipt" in values:
                raise VerificationError("no trusted keys for presented evidence")
            return await self._badge(host, version, bind)
        token = receipt = None
        if "x-ans-status-token" in values:
            token = verify_status_token(
                decode_standard(values["x-ans-status-token"]),
                self._keys,
                now=self.clock(),
                skew=self._skew,
            )
        if "x-scitt-receipt" in values:
            try:
                receipt = verify_receipt(decode_standard(values["x-scitt-receipt"]), self._keys)
            except MalformedReceipt:
                if caller:
                    raise
        if receipt and token:
            return bind(_pair(receipt, token, self._skew))

        # A surviving statement must agree with the badge even when its companion is absent.
        if receipt:
            event = _agent_event(receipt)
            expected = event.name, event.ans_id
        elif token:
            group = token.valid_identity_certs if caller else token.valid_server_certs
            if fingerprint(cert) not in {entry.fingerprint for entry in group}:
                raise FingerprintMismatch("peer certificate absent from status token")
            expected = token.name, token.agent_id
        else:
            expected = None
        if expected and (expected[0].host != host or (version and expected[0].version != version)):
            raise VerificationError("partial evidence disagrees with peer")
        peer = await self._badge(host, expected[0].version if expected else version, bind)
        if expected and (peer.name, peer.agent_id) != expected:
            raise VerificationError("badge disagrees with partial evidence")
        return peer

    def _trusted_log(self, record: BadgeRecord) -> LogClient:
        for log in self._logs:
            try:
                log.badge_id(record)
            except VerificationError:
                continue
            return log
        raise VerificationError("badge URL outside configured TL origins")

    async def _badge(
        self, host: str, version: str | None, bind: Callable[[Badge], PeerIdentity]
    ) -> PeerIdentity:
        if self._resolver is None:
            raise VerificationError("peer artifacts missing and no badge tier configured")
        records = await badge_records(host, self._resolver, version=version)
        best = None
        last_error: ANSError | None = None
        for record in dict.fromkeys(records):
            try:
                log = self._trusted_log(record)
                try:
                    peer = bind(await log.fetch_badge(record, host=host))
                except FingerprintMismatch:
                    peer = bind(await log.fetch_badge(record, host=host))
                if peer.status == "ACTIVE":
                    return peer
                if best is None or peer.status == "WARNING":
                    best = peer
            except ANSError as exc:
                last_error = exc
        if best is not None:
            return best
        if last_error is not None:
            raise last_error
        raise VerificationError("no matching badge")
