"""An HTTP/1.1 caller which authenticates the live TLS peer before writing a request."""

import asyncio
import math
import ssl
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from urllib.parse import urlsplit

import h11
from cryptography import x509

from .certificates import identity_name
from .dpop import DPoPSigner, _bind_dpop, normalize_htu
from .errors import InvalidInput, ProtocolError, TransportError, VerificationError
from .headers import Artifacts, security_headers
from .names import canonical_host
from .refresh import ArtifactSupplier
from .tls import PeerVerifier, _leaf
from .verify import PeerIdentity, bind_mtls, check_validity

_RESERVED = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "expect",
    "upgrade",
    "trailer",
    "dpop",
    "authorization",
    "x-ans-status-token",
    "x-scitt-receipt",
}


@dataclass(frozen=True, slots=True)
class AgentResponse:
    status_code: int
    headers: tuple[tuple[bytes, bytes], ...]
    content: bytes
    peer: PeerIdentity


class AgentClient:
    """Each request owns and closes its connection. The caller owns the supplier and logs."""

    def __init__(
        self,
        tls: ssl.SSLContext,
        peers: PeerVerifier,
        supplier: ArtifactSupplier | None,
        *,
        signer: DPoPSigner | None = None,
        mtls_certificate: x509.Certificate | None = None,
        timeout: float = 15.0,
        max_response_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        if not tls.check_hostname or tls.verify_mode != ssl.CERT_REQUIRED:
            raise InvalidInput("a hostname-verifying TLS client context is required")
        if signer is not None:
            if mtls_certificate is not None or supplier is None:
                raise InvalidInput("DPoP requires a SCITT supplier and no mTLS certificate")
            self._identity = signer.certificate
        elif mtls_certificate is not None:
            identity_name(mtls_certificate)
            self._identity = mtls_certificate
        else:
            raise InvalidInput("select one DPoP signer or mTLS client certificate")
        if timeout <= 0 or not math.isfinite(timeout) or max_response_bytes < 0:
            raise InvalidInput("invalid timeout or body bound")
        self._tls = tls
        self._peers = peers
        self._supplier = supplier
        self._signer = signer
        self._timeout = timeout
        self._limit = max_response_bytes

    async def request(
        self,
        method: str,
        url: str,
        *,
        content: bytes = b"",
        version: str | None = None,
        prior: Artifacts | None = None,
        headers: Mapping[str, str] | None = None,
        access_token: str | None = None,
    ) -> AgentResponse:
        """Send exactly the supplied content, without automatic redirects, retries or decoding."""
        target = urlsplit(normalize_htu(url))
        if target.scheme != "https" or not target.hostname or "#" in url:
            raise InvalidInput("expected an HTTPS agent URL without a fragment")
        host = canonical_host(target.hostname)
        if not isinstance(content, bytes) or method.upper() == "CONNECT":
            raise InvalidInput("expected buffered HTTP content and a non-tunnel method")
        if access_token is not None and self._signer is None:
            raise InvalidInput("access_token requires a DPoP signer")
        fields = list((headers or {}).items())
        if any(k.lower() in _RESERVED for k, _ in fields):
            raise InvalidInput("application headers cannot override transport or security headers")
        path = target.path + ("?" + urlsplit(url).query if "?" in url else "")
        fields.extend(
            [
                ("Host", target.netloc),
                ("Connection", "close"),
                ("Content-Length", str(len(content))),
            ]
        )
        try:
            async with asyncio.timeout(self._timeout):
                reader, writer = await asyncio.open_connection(
                    host,
                    target.port or 443,
                    ssl=self._tls,
                    server_hostname=host,
                    ssl_shutdown_timeout=1.0,
                )
                try:
                    session = writer.get_extra_info("ssl_object")
                    cert = _leaf(session, host=host)
                    if session.selected_alpn_protocol() not in (None, "http/1.1"):
                        raise ProtocolError("HTTP/1.1 required")
                    peer = await self._peers._authenticate(
                        cert, host, version, prior.headers() if prior else ()
                    )
                    now = self._peers.clock()
                    if self._supplier is None:
                        check_validity(self._identity, now)
                    else:
                        artifacts, own = self._supplier.current()
                        if self._signer:
                            _bind_dpop(self._identity, own.token)
                        else:
                            bind_mtls(self._identity, own, now=now)
                        fields.extend(artifacts.headers().items())
                    if self._signer:
                        proof = self._signer.sign(
                            method, url, content=content, access_token=access_token, now=now
                        )
                        fields.append(("DPoP", proof))
                        if access_token is not None:
                            fields.append(("Authorization", "DPoP " + access_token))
                    request = h11.Request(method=method, target=path, headers=fields)
                    conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=1024 * 1024)
                    for event in (request, h11.Data(data=content), h11.EndOfMessage()):
                        writer.write(conn.send(event) or b"")
                    await writer.drain()
                    return await self._receive(reader, conn, cert, peer)
                finally:
                    writer.close()
                    with suppress(OSError, TimeoutError):
                        await writer.wait_closed()
        except ssl.SSLCertVerificationError as exc:
            raise VerificationError("TLS certificate verification failed") from exc
        except OSError as exc:
            raise TransportError("agent HTTPS request failed") from exc
        except (UnicodeError, h11.LocalProtocolError) as exc:
            raise InvalidInput("invalid HTTP request") from exc
        except h11.RemoteProtocolError as exc:
            raise ProtocolError("invalid HTTP response") from exc

    async def _receive(
        self,
        reader: asyncio.StreamReader,
        conn: h11.Connection,
        cert: x509.Certificate,
        prior: PeerIdentity,
    ) -> AgentResponse:
        body = bytearray()
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                conn.receive_data(await reader.read(64 * 1024))
            elif isinstance(event, h11.InformationalResponse):
                if event.status_code == 101 or security_headers(event.headers):
                    raise ProtocolError("unexpected protocol switch or security headers")
            elif isinstance(event, h11.Response):
                status = event.status_code
                fields = tuple(event.headers.raw_items())
                peer = await self._peers._authenticate(
                    cert, prior.name.host, prior.name.version, fields
                )
                if peer.agent_id != prior.agent_id:
                    raise VerificationError("server registration changed during request")
            elif isinstance(event, h11.Data):
                if len(body) + len(event.data) > self._limit:
                    raise ProtocolError("response exceeds configured limit")
                body.extend(event.data)
            elif isinstance(event, h11.EndOfMessage):
                if security_headers(event.headers):
                    raise ProtocolError("security headers forbidden in trailers")
                return AgentResponse(status, fields, bytes(body), peer)
            else:
                raise ProtocolError("incomplete agent response")
