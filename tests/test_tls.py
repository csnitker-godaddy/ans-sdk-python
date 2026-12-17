import asyncio
import base64
import json
import ssl
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any

import httpx
import pytest
from artifacts import (
    CALLEE,
    CALLER,
    CLIENT_KEY,
    KEYS,
    NOW,
    SERVER_KEY,
    VECTORS,
    binary,
    certificate,
    token_with,
)
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ans_sdk.agent import AgentClient
from ans_sdk.discovery import Answer, Kind
from ans_sdk.dpop import DPoPSigner, DPoPVerifier
from ans_sdk.errors import (
    DiscoveryError,
    FingerprintMismatch,
    InactiveAgent,
    InvalidInput,
    VerificationError,
)
from ans_sdk.events import Badge
from ans_sdk.headers import Artifacts
from ans_sdk.log import LogClient
from ans_sdk.names import ANSName
from ans_sdk.refresh import ArtifactSupplier
from ans_sdk.replay import MemoryReplayStore
from ans_sdk.tls import PeerVerifier
from ans_sdk.verify import bind_mtls, bind_server

HOST = "payments.example.com"
CLIENT_CERT = certificate(CALLER, "identityCertificate")
SERVER_CERT = certificate(CALLEE, "serverCertificate")
CLIENT_PAIR = Artifacts(binary(CALLER, "receipt"), binary(CALLER, "statusToken"))
SERVER_PAIR = Artifacts(binary(CALLEE, "receipt"), binary(CALLEE, "statusToken"))
CLIENT_NAME = ANSName("agent.example.com", "1.2.3")
CLIENT_ID = "550e8400-e29b-41d4-a716-446655440000"
SERVER_ID = "550e8400-e29b-41d4-a716-446655440001"
LOG = "https://log.example"
PEM = serialization.Encoding.PEM


@pytest.fixture
def contexts(tmp_path: Path) -> Callable[..., tuple[ssl.SSLContext, ssl.SSLContext]]:
    def create(*, mtls: bool = True) -> tuple[ssl.SSLContext, ssl.SSLContext]:
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cadata=binary(CALLEE, "serverCA"))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if mtls:
            server.verify_mode = ssl.CERT_REQUIRED
            server.load_verify_locations(cadata=binary(CALLER, "identityCA"))
        for context, leaf, key in (
            (client, CLIENT_CERT, CLIENT_KEY),
            (server, SERVER_CERT, SERVER_KEY),
        ):
            if context is client and not mtls:
                continue
            bundle = tmp_path / "bundle.pem"
            bundle.write_bytes(
                key.private_bytes(
                    PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
                + leaf.public_bytes(PEM)
            )
            context.load_cert_chain(bundle)
        return client, server

    return create


def handshake(
    client: ssl.SSLContext,
    server: ssl.SSLContext,
    *,
    host: str = HOST,
) -> tuple[ssl.SSLObject, ssl.SSLObject]:
    a, b, c, d = (ssl.MemoryBIO() for _ in range(4))
    pair = client.wrap_bio(a, b, server_hostname=host), server.wrap_bio(c, d, server_side=True)
    for _ in range(10):
        done = 0
        for session, outgoing, incoming in ((pair[0], b, c), (pair[1], d, a)):
            try:
                session.do_handshake()
                done += 1
            except ssl.SSLWantReadError:
                pass
            incoming.write(outgoing.read())
        if done == 2:
            return pair
    raise AssertionError("TLS handshake failed")


@pytest.fixture
def tls(
    contexts: Callable[..., tuple[ssl.SSLContext, ssl.SSLContext]],
) -> tuple[ssl.SSLObject, ssl.SSLObject]:
    return handshake(*contexts())


class DNS:
    def __init__(self, host: str, *records: str) -> None:
        self.host = host
        self.records = records
        self.calls = 0

    async def query(self, owner: str, kind: Kind) -> Answer:
        assert (owner, kind) == ("_ans-badge." + self.host, "TXT")
        self.calls += 1
        return Answer(self.records, "unsigned")


def pointer(id_: str, version: str = "1.2.3", origin: str = LOG) -> str:
    return f"v=ans-badge1; version=v{version}; url={origin}/v1/agents/{id_}"


async def test_tls_authenticated_both_ways(tls: tuple[ssl.SSLObject, ssl.SSLObject]) -> None:
    verifier = PeerVerifier(KEYS, clock=lambda: NOW)
    server = await verifier.verify_callee(tls[0], HOST, SERVER_PAIR.headers(), version="1.2.3")
    assert server.name == ANSName(HOST, "1.2.3")
    client = await verifier.verify_mtls(tls[1], CLIENT_PAIR.headers())
    assert client.name == CLIENT_NAME
    with pytest.raises(VerificationError, match="hostname"):
        await verifier.verify_callee(tls[0], "wrong.example", SERVER_PAIR.headers())
    with pytest.raises(VerificationError, match="version"):
        await verifier.verify_callee(tls[0], HOST, SERVER_PAIR.headers(), version="2.0.0")
    with pytest.raises(VerificationError):
        await verifier.verify_mtls(tls[0], CLIENT_PAIR.headers())
    with pytest.raises(VerificationError, match="Method B"):
        await verifier.verify_mtls(tls[1], {"DPoP": "proof", **CLIENT_PAIR.headers()})
    with pytest.raises(VerificationError, match="request-only"):
        await verifier.verify_callee(tls[0], HOST, {"DPoP": "proof", **SERVER_PAIR.headers()})
    with pytest.raises(VerificationError, match="missing"):
        await verifier.verify_mtls(tls[1], {})


async def test_tls_requires_chain_and_verified_role(
    contexts: Callable[..., tuple[ssl.SSLContext, ssl.SSLContext]],
) -> None:
    client, server = contexts()
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(client, server, host="other.example")
    with pytest.raises(ssl.SSLError):
        handshake(contexts(mtls=False)[0], server)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), server)
    client, server = contexts(mtls=False)
    client.check_hostname = False
    unverified, no_client = handshake(client, server)
    verifier = PeerVerifier(KEYS, clock=lambda: NOW)
    with pytest.raises(VerificationError):
        await verifier.verify_mtls(no_client, CLIENT_PAIR.headers())
    with pytest.raises(VerificationError):
        await verifier.verify_callee(unverified, HOST, SERVER_PAIR.headers())


@pytest.mark.parametrize("name", ["Authorization", "DPoP", "X-SCITT-Receipt", "X-ANS-Status-Token"])
async def test_no_duplicate_headers(tls: tuple[ssl.SSLObject, ssl.SSLObject], name: str) -> None:
    verifier = PeerVerifier(KEYS, clock=lambda: NOW)
    fields = [(name, "one"), (name.lower(), "two")]
    with pytest.raises(VerificationError, match="duplicate"):
        await verifier.verify_callee(tls[0], HOST, fields)
    with pytest.raises(VerificationError, match="duplicate"):
        await verifier.verify_mtls(tls[1], fields)


async def test_caller_badge_selection_and_absence(tls: tuple[ssl.SSLObject, ssl.SSLObject]) -> None:
    dns = DNS(
        CLIENT_NAME.host,
        pointer(SERVER_ID, "2.0.0"),
        pointer(CLIENT_ID, origin="https://other.example"),
        pointer(CLIENT_ID),
    )
    hits = []

    def handler(req: httpx.Request) -> httpx.Response:
        hits.append(str(req.url))
        return httpx.Response(200, json=CALLER["badge"])

    async with LogClient(LOG, transport=httpx.MockTransport(handler)) as log:
        verifier = PeerVerifier(KEYS, resolver=dns, logs=[log], clock=lambda: NOW)
        peer = await verifier.verify_mtls(tls[1], {})
        assert peer.name == CLIENT_NAME
        assert hits == [f"{LOG}/v1/agents/{CLIENT_ID}"]
        dns.records = (pointer(SERVER_ID, "2.0.0"),)
        with pytest.raises(DiscoveryError):
            await verifier.verify_mtls(tls[1], {})
        dns.records = (pointer(CLIENT_ID, origin="https://log.example.evil.example"),)
        with pytest.raises(VerificationError):
            await verifier.verify_mtls(tls[1], {})
        assert len(hits) == 1


async def test_callee_prefer_active_and_retry_rotation(
    tls: tuple[ssl.SSLObject, ssl.SSLObject],
) -> None:
    other_id = SERVER_ID[:-1] + "2"
    dns = DNS(HOST, pointer(CLIENT_ID, "3.0.0"), pointer(other_id, "1.0.0"), pointer(SERVER_ID))
    old = deepcopy(CALLEE["badge"])
    old["status"] = "DEPRECATED"
    event = old["payload"]["producer"]["event"]
    event.update(ansId=other_id, ansName=f"ans://v1.0.0.{HOST}")
    event["agent"]["version"] = "v1.0.0"
    stale = deepcopy(CALLEE["badge"])
    stale["payload"]["producer"]["event"]["attestations"]["serverCerts"][0]["fingerprint"] = (
        "SHA256:" + "0" * 64
    )
    hits: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        id_ = req.url.path.split("/")[-1]
        hits.append(id_)
        if id_ == CLIENT_ID:
            return httpx.Response(503)
        if id_ == other_id:
            return httpx.Response(200, json=old)
        return httpx.Response(200, json=stale if hits.count(id_) == 1 else CALLEE["badge"])

    async with LogClient(LOG, transport=httpx.MockTransport(handler)) as log:
        verifier = PeerVerifier(KEYS, resolver=dns, logs=[log], clock=lambda: NOW)
        peer = await verifier.verify_callee(tls[0], HOST, {})
        assert peer.status == "ACTIVE" and str(peer.agent_id) == SERVER_ID
        assert hits == [CLIENT_ID, other_id, SERVER_ID, SERVER_ID]
        older = await verifier.verify_callee(tls[0], HOST, {}, version="1.0.0")
        assert older.status == "DEPRECATED" and hits[-1] == other_id
        malformed = Artifacts(b"bad", SERVER_PAIR.status_token)
        assert await verifier.verify_callee(tls[0], HOST, malformed.headers()) == peer
        assert hits[-1] == SERVER_ID


async def test_no_downgrade_on_failed_evidence(tls: tuple[ssl.SSLObject, ssl.SSLObject]) -> None:
    dns = DNS(HOST, pointer(SERVER_ID))
    async with LogClient(
        LOG, transport=httpx.MockTransport(lambda req: pytest.fail("no badge request"))
    ) as log:
        verifier = PeerVerifier(KEYS, resolver=dns, logs=[log], clock=lambda: NOW)
        sig = SERVER_PAIR.receipt
        for pair in (
            Artifacts(sig[:-1] + bytes([sig[-1] ^ 1]), SERVER_PAIR.status_token),
            Artifacts(sig, token_with({2: "REVOKED"}, CALLEE)),
            Artifacts(sig, token_with({7: []}, CALLEE)),
            Artifacts(sig, token_with({4: NOW - 1, 3: NOW - 2}, CALLEE)),
            CLIENT_PAIR,
        ):
            with pytest.raises(VerificationError):
                await verifier.verify_callee(tls[0], HOST, pair.headers())
        assert dns.calls == 0


async def test_partial_evidence_must_agree_with_live_badge(
    tls: tuple[ssl.SSLObject, ssl.SSLObject],
) -> None:
    badge = deepcopy(CALLEE["badge"])
    dns = DNS(HOST, pointer(SERVER_ID))
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=badge))
    async with LogClient(LOG, transport=transport) as log:
        verifier = PeerVerifier(KEYS, resolver=dns, logs=[log], clock=lambda: NOW)
        for key, value in SERVER_PAIR.headers().items():
            peer = await verifier.verify_callee(tls[0], HOST, {key: value})
            assert str(peer.agent_id) == SERVER_ID
        assert dns.calls == 2
        partial = Artifacts(SERVER_PAIR.receipt, token_with({7: []}, CALLEE)).headers()
        del partial["X-SCITT-Receipt"]
        with pytest.raises(FingerprintMismatch):
            await verifier.verify_callee(tls[0], HOST, partial)
        with pytest.raises(VerificationError, match="partial"):
            await verifier.verify_callee(tls[0], HOST, {"X-SCITT-Receipt": CALLER["receipt"]})
        assert dns.calls == 2
        badge["payload"]["producer"]["event"]["ansId"] = CLIENT_ID
        other = PeerVerifier(
            KEYS, resolver=DNS(HOST, pointer(CLIENT_ID)), logs=[log], clock=lambda: NOW
        )
        for key, value in SERVER_PAIR.headers().items():
            with pytest.raises(VerificationError, match="badge disagrees"):
                await other.verify_callee(tls[0], HOST, {key: value})


def test_agent_client_rejects_incomplete_authentication(
    contexts: Callable[..., tuple[ssl.SSLContext, ssl.SSLContext]],
) -> None:
    client, _ = contexts()
    peers = PeerVerifier(KEYS)
    with pytest.raises(InvalidInput, match="select"):
        AgentClient(client, peers, None)
    with pytest.raises(InvalidInput, match="supplier"):
        AgentClient(client, peers, None, signer=DPoPSigner(CLIENT_KEY, CLIENT_CERT))
    client.check_hostname = False
    with pytest.raises(InvalidInput, match="hostname"):
        AgentClient(client, peers, None, mtls_certificate=CLIENT_CERT)


def test_badge_binding_v1_groups_and_expiry() -> None:
    raw = deepcopy(CALLER["badge"])
    raw["schemaVersion"] = "V1"
    att = raw["payload"]["producer"]["event"]["attestations"]
    att["serverCert"] = att.pop("serverCerts")[0]
    att["identityCert"] = att.pop("identityCerts")[0]
    assert bind_mtls(CLIENT_CERT, Badge.model_validate(raw), now=NOW).name == CLIENT_NAME
    att["validIdentityCerts"] = None
    with pytest.raises(VerificationError):
        bind_mtls(CLIENT_CERT, Badge.model_validate(raw), now=NOW)
    att["validIdentityCerts"] = []
    with pytest.raises(FingerprintMismatch):
        bind_mtls(CLIENT_CERT, Badge.model_validate(raw), now=NOW)
    att["validIdentityCerts"] = [att["identityCert"]]
    att["serverCert"]["notAfter"] = "2025-12-31T00:00:00Z"
    with pytest.raises(InactiveAgent):
        bind_mtls(CLIENT_CERT, Badge.model_validate(raw), now=NOW)
    for status in ("REVOKED", "EXPIRED", "UNKNOWN"):
        with pytest.raises(InactiveAgent):
            bind_server(
                SERVER_CERT,
                Badge.model_validate({**CALLEE["badge"], "status": status}),
                host=HOST,
                now=NOW,
            )


@pytest.mark.parametrize("method", ["mtls", "dpop", "dpop-uri-only"])
async def test_live_agent_exchange(
    method: str,
    monkeypatch: pytest.MonkeyPatch,
    contexts: Callable[..., tuple[ssl.SSLContext, ssl.SSLContext]],
) -> None:
    mtls = method == "mtls"
    client, server = contexts(mtls=mtls)
    peers = PeerVerifier(KEYS, clock=lambda: NOW)
    cert, pair = CLIENT_CERT, CLIENT_PAIR
    if method == "dpop-uri-only":
        cases = json.loads((VECTORS / "dpop.json").read_text())
        case = next(c for c in cases if c["id"] == "x5c-uri-only")
        fields = case["input"]
        header = json.loads(base64.urlsafe_b64decode(fields["dpop"].split(".")[0] + "=="))
        cert = x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0]))
        pair = Artifacts(CLIENT_PAIR.receipt, binary(fields, "statusToken"))
        assert case["expected"]["mtls"] is False
        with pytest.raises(InvalidInput, match="DNS SAN"):
            AgentClient(client, peers, None, mtls_certificate=cert)
    captured: list[tuple[bytes, bytes]] = []
    failures: list[Exception] = []
    responses = list(SERVER_PAIR.headers().items())
    connected: asyncio.Queue[bytes] = asyncio.Queue()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        first = await reader.readline()
        connected.put_nowait(first)
        try:
            if not first:
                return
            method, path, _ = first.decode().split()
            fields = []
            while (line := await reader.readline()) != b"\r\n":
                if not line:
                    raise AssertionError("unexpected EOF")
                key, value = line.rstrip(b"\r\n").split(b": ", 1)
                fields.append((key, value))
            body = await reader.readexactly(int(dict(fields)[b"Content-Length"]))
            if mtls:
                peer = await peers.verify_mtls(writer.get_extra_info("ssl_object"), fields)
            else:
                peer = await verifier.verify(method, origin + path, fields, content=body)
            assert peer.name == CLIENT_NAME
            captured.append((body, dict(fields).get(b"DPoP", b"")))
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n")
            for name, text in responses:
                writer.write(f"{name}: {text}\r\n".encode())
            writer.write(b"\r\n2\r\nok\r\n0\r\n\r\n")
            await writer.drain()
        except Exception as exc:
            failures.append(exc)
        finally:
            writer.close()

    dial = asyncio.open_connection

    async def local(
        host: str, port: int, **kwargs: Any
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        assert kwargs["server_hostname"] == host == HOST
        return await dial("127.0.0.1", port, **kwargs)

    monkeypatch.setattr(asyncio, "open_connection", local)
    reads: list[str] = []

    def handle(req: httpx.Request) -> httpx.Response:
        reads.append(req.url.path)
        value = pair.receipt if req.url.path.endswith("/receipt") else pair.status_token
        return httpx.Response(200, content=value)

    listener = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server)
    port = listener.sockets[0].getsockname()[1]
    origin = f"https://{HOST}:{port}"
    url = origin + "/a/../b%2fc?keep=%2F"
    verifier = DPoPVerifier(
        KEYS, trusted_authorities=[f"{HOST}:{port}"], replay=MemoryReplayStore(), clock=lambda: NOW
    )
    async with (
        listener,
        LogClient(LOG, transport=httpx.MockTransport(handle)) as log,
        ArtifactSupplier(log, CLIENT_ID, CLIENT_NAME, KEYS, clock=lambda: NOW) as supplier,
    ):
        agent = AgentClient(
            client,
            peers,
            supplier,
            signer=None if mtls else DPoPSigner(CLIENT_KEY, cert),
            mtls_certificate=CLIENT_CERT if mtls else None,
            max_response_bytes=2,
        )
        for content in (b"", b"hello", b"hello"):
            response = await agent.request(
                "POST",
                url,
                content=content,
                prior=SERVER_PAIR,
                access_token=None if mtls else "token",
            )
            assert await connected.get() == b"POST /a/../b%2fc?keep=%2F HTTP/1.1\r\n"
            assert response.content == b"ok" and response.status_code == 200
            assert response.peer.name.host == HOST
            assert captured[-1][0] == content
        if not mtls:
            assert len({proof for _, proof in captured}) == 3
        for prior in (
            None,
            CLIENT_PAIR,
            Artifacts(SERVER_PAIR.receipt, token_with({2: "REVOKED"}, CALLEE)),
        ):
            with pytest.raises(VerificationError):
                await agent.request("POST", url, prior=prior, content=b"never send")
            assert await asyncio.wait_for(connected.get(), 2) == b""
        with pytest.raises(InvalidInput):
            await agent.request("POST", url, prior=SERVER_PAIR, headers={"aUThorization": "wrong"})
        responses.append(("X-ANS-Status-Token", responses[1][1]))
        with pytest.raises(VerificationError, match="duplicate"):
            await agent.request("POST", url, prior=SERVER_PAIR)
        responses[:] = list(
            Artifacts(SERVER_PAIR.receipt, token_with({2: "REVOKED"}, CALLEE)).headers().items()
        )
        with pytest.raises(InactiveAgent):
            await agent.request("POST", url, prior=SERVER_PAIR)
        assert len(reads) == 2
        if mtls:
            responses.clear()

            def badge(req: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200, json=(CALLER if req.url.path.endswith(CLIENT_ID) else CALLEE)["badge"]
                )

            async with LogClient(LOG, transport=httpx.MockTransport(badge)) as badge_log:
                peers = PeerVerifier(
                    None,
                    resolver=DNS(CLIENT_NAME.host, pointer(CLIENT_ID)),
                    logs=[badge_log],
                    clock=lambda: NOW,
                )
                outbound = PeerVerifier(
                    None,
                    resolver=DNS(HOST, pointer(SERVER_ID)),
                    logs=[badge_log],
                    clock=lambda: NOW,
                )
                badge_client = AgentClient(client, outbound, None, mtls_certificate=CLIENT_CERT)
                result = await badge_client.request("POST", url, version="1.2.3", content=b"badge")
                assert result.peer.name.host == HOST and captured[-1] == (b"badge", b"")
        assert not failures
