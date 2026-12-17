from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from ans_sdk.discovery import BadgeRecord
from ans_sdk.errors import APIError, Gone, InvalidInput, ProtocolError, VerificationError
from ans_sdk.log import RECEIPT_TYPE, LogClient
from ans_sdk.scitt import MAX_RECEIPT, MAX_TOKEN, TOKEN_TYPE

HOST = "agent.example.com"
ID = "550e8400-e29b-41d4-a716-446655440000"
WHO = "0193f0c5-7b2e-7a41-9c3d-2f9a1e4b6d80"
AGENT = f"/v1/agents/{ID}"
IDENTITY = f"/v1/identities/{WHO}"
LOG = "https://log.example"
STAMP = "2026-01-01T00:00:00Z"
EVENT = {
    "ansId": ID,
    "ansName": f"ans://v1.2.3.{HOST}",
    "eventType": "AGENT_REGISTERED",
    "agent": {"version": "1.2.3", "host": HOST},
    "raId": "ra.example",
    "timestamp": STAMP,
}


def envelope(event: dict[str, Any], status: str) -> dict[str, Any]:
    return {
        "schemaVersion": "V2",
        "status": status,
        "signature": "tl",
        "payload": {
            "logId": ID,
            "producer": {"keyId": "ra", "signature": "producer", "event": event},
        },
    }


async def test_public_log() -> None:
    badge = envelope(EVENT, "WARNING")
    badge.update({"identitiesUnavailable": True})
    who = envelope(
        {
            "identityId": WHO,
            "eventType": "IDENTITY_REVOKED",
            "kind": "did:web",
            "value": "did:web:example.com",
            "timestamp": STAMP,
            "revokedAt": STAMP,
        },
        "REVOKED",
    )
    checkpoint = {
        "logSize": 2,
        "rootHash": "hash",
        "originName": "log.example",
        "checkpointFormat": "c2sp-tlog/v1",
        "checkpointText": "text",
        "createdAt": STAMP,
        "signatures": [],
    }
    json_responses = {
        AGENT: badge,
        f"{AGENT}/audit": {"records": [badge]},
        IDENTITY: who,
        f"{IDENTITY}/audit": {"records": [who]},
        f"{IDENTITY}/agents": {"agents": [{"ansId": ID}], "total": 1},
        f"{AGENT}/identities": {"identities": [], "total": 0},
        f"{AGENT}/identities/history": {"records": []},
        "/v1/log/checkpoint": checkpoint,
        "/v1/log/checkpoint/history": {
            "checkpoints": [checkpoint],
            "pagination": {"total": 1, "nextOffset": None},
        },
        "/v1/log/schema/V2": {"type": "object"},
    }
    binary = {
        f"{AGENT}/receipt": RECEIPT_TYPE,
        f"{IDENTITY}/receipt": RECEIPT_TYPE,
        f"{AGENT}/status-token": TOKEN_TYPE,
        "/root-keys": "text/plain",
        "/checkpoint": "text/plain",
        "/tile/1/x001/024": "application/octet-stream",
        "/tile/0/001.p/23": "application/octet-stream",
        "/tile/entries/123": "application/octet-stream",
        "/tile/entries/005.p/1": "application/octet-stream",
    }

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET" and "authorization" not in req.headers
        path = req.url.path
        if path == "/v1/log/checkpoint/history":
            assert dict(req.url.params) == {
                "limit": "1",
                "offset": "0",
                "fromSize": "2",
                "toSize": "2",
                "order": "ASC",
                "since": "2026-01-01T00:00:00+00:00",
            }
        if path.endswith("/audit"):
            assert dict(req.url.params) == {"limit": "50", "offset": "0"}
        if path in binary:
            media_type = binary.pop(path)
            assert req.headers["accept"] == media_type
            return httpx.Response(200, content=b"value", headers={"Content-Type": media_type})
        return httpx.Response(200, json=json_responses.pop(path))

    async with LogClient(LOG, transport=httpx.MockTransport(handler)) as log:
        response = await log.fetch_badge(BadgeRecord("1.2.3", LOG + AGENT), host=HOST)
        assert response.identities_unavailable and response.identities is None
        assert [b async for b in log.iter_audit(ID)] == [response]
        assert (await log.get_identity_badge(WHO)).status == "REVOKED"
        assert len((await log.get_identity_audit(WHO)).records) == 1
        assert (await log.get_identity_agents(WHO)).total == 1
        assert (await log.get_agent_identities(ID)).identities == ()
        assert not (await log.get_agent_identity_history(ID)).records
        assert await log.get_receipt(ID) == b"value"
        assert await log.get_identity_receipt(WHO) == b"value"
        assert await log.get_status_token(ID) == b"value"
        assert await log.get_root_keys() == "value"
        assert await log.get_checkpoint_note() == b"value"
        assert (await log.get_checkpoint()).log_size == 2
        history = await log.get_checkpoint_history(
            limit=1, from_size=2, to_size=2, since=datetime(2026, 1, 1, tzinfo=UTC), order="ASC"
        )
        assert history.pagination.total == 1
        assert await log.get_schema("V2") == {"type": "object"}
        assert await log.get_tile(1, 1024) == b"value"
        assert await log.get_tile(0, 1, width=23) == b"value"
        assert await log.get_entry_tile(123) == b"value"
        assert await log.get_entry_tile(5, width=1) == b"value"
        assert not binary and not json_responses


async def test_before_fetch_trust_and_version() -> None:
    hits = []

    def handler(req: httpx.Request) -> httpx.Response:
        hits.append(str(req.url))
        return httpx.Response(200, json=envelope(EVENT, "ACTIVE"))

    async with LogClient(LOG, transport=httpx.MockTransport(handler)) as log:
        for url in (
            "http://log.example" + AGENT,
            "https://log.example.evil.test" + AGENT,
            "https://user@log.example" + AGENT,
            LOG + ":8443" + AGENT,
            LOG + AGENT + "?redirect=true",
            LOG + AGENT + "/receipt",
            LOG + "/v1/agents/../anything",
        ):
            with pytest.raises(VerificationError):
                await log.fetch_badge(BadgeRecord("1.2.3", url), host=HOST)
        assert hits == []
        with pytest.raises(VerificationError, match="version"):
            await log.fetch_badge(BadgeRecord("2.0.0", LOG + AGENT), host=HOST)
        assert hits == [LOG + AGENT]
        with pytest.raises(InvalidInput):
            await log.get_tile(-1, 0)
        with pytest.raises(InvalidInput):
            await log.get_tile(1, 0, width=256)


async def test_log_status_and_retry() -> None:
    responses = iter(
        [
            httpx.Response(410, json={"detail": "expired"}),
            httpx.Response(501),
            httpx.Response(503, headers={"Retry-After": "7"}),
            httpx.Response(302, headers={"Location": "https://other.example/"}),
        ]
    )
    async with LogClient(LOG, transport=httpx.MockTransport(lambda req: next(responses))) as log:
        with pytest.raises(Gone):
            await log.get_status_token(ID)
        with pytest.raises(APIError) as exc:
            await log.get_status_token(ID)
        assert exc.value.status_code == 501
        with pytest.raises(APIError) as exc:
            await log.get_receipt(ID)
        assert exc.value.retry_after == "7"
        with pytest.raises(APIError) as exc:
            await log.get_badge(ID)
        assert exc.value.status_code == 302


async def test_offset_iterators_and_exact_tree_filters() -> None:
    checkpoint = {
        "logSize": 2,
        "rootHash": "h",
        "originName": "log.example",
        "checkpointFormat": "c2sp-tlog/v1",
        "checkpointText": "text",
        "createdAt": STAMP,
        "signatures": [],
    }
    identity = {
        "identityId": WHO,
        "kind": "did:web",
        "value": "did:web:example.com",
        "identityStatus": "REVOKED",
    }
    event = {**identity, "eventType": "IDENTITY_LINKED", "timestamp": STAMP, "ansIds": [ID]}
    calls: dict[str, list[int]] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        query = req.url.params
        path = req.url.path
        offset = int(query["offset"])
        calls.setdefault(path, []).append(offset)
        if path.endswith("/checkpoint/history"):
            assert query["fromSize"] == "1" and query["toSize"] == str(2**63 - 1)
            assert query["order"] == "ASC" and query["limit"] == "1"
            return httpx.Response(
                200,
                json={
                    "checkpoints": [{**checkpoint, "logSize": offset + 1}],
                    "pagination": {"total": 2, "nextOffset": 1 if offset == 0 else None},
                },
            )
        if path.endswith("/identities"):
            return httpx.Response(200, json={"identities": [identity], "total": 2})
        if path.endswith("/agents"):
            return httpx.Response(200, json={"agents": [{"ansId": ID}], "total": 2})
        is_agent = path == AGENT + "/audit"
        obj = envelope(EVENT, "ACTIVE") if is_agent else envelope(event, "VERIFIED")
        return httpx.Response(200, json={"records": [obj] if offset == 0 else []})

    async with LogClient(LOG, transport=httpx.MockTransport(handler)) as log:
        assert len([b async for b in log.iter_audit(ID, limit=1)]) == 1
        assert len([b async for b in log.iter_identity_audit(WHO, limit=1)]) == 1
        assert len([b async for b in log.iter_agent_identity_history(ID, limit=1)]) == 1
        assert len([a async for a in log.iter_identity_agents(WHO, limit=1)]) == 2
        assert [i.identity_status async for i in log.iter_agent_identities(ID, limit=1)] == [
            "REVOKED"
        ] * 2
        assert [
            h.log_size
            async for h in log.iter_checkpoint_history(
                limit=1, from_size=1, to_size=2**63 - 1, order="ASC"
            )
        ] == [1, 2]
        assert len(calls) == 6 and all(values == [0, 1] for values in calls.values())
        for size in (0, -1, 2**63):
            with pytest.raises(InvalidInput):
                await log.get_checkpoint_history(from_size=size)
            with pytest.raises(InvalidInput):
                await log.get_checkpoint_history(to_size=size)
        with pytest.raises(InvalidInput):
            await log.get_checkpoint_history(limit=101)
        with pytest.raises(InvalidInput):
            await log.get_checkpoint_history(since=datetime(2026, 1, 1))


async def test_bounded_artifact_stream_and_error_bodies() -> None:
    class Oversized(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield bytes(MAX_TOKEN)
            yield b"x"
            pytest.fail("read past the configured limit")

    class Interrupted(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"{"
            raise httpx.ReadError("incomplete error body")

    responses = iter(
        [
            httpx.Response(200, stream=Oversized()),
            httpx.Response(200, content=bytes(MAX_TOKEN)),
            httpx.Response(200, content=bytes(MAX_RECEIPT + 1)),
            httpx.Response(410, stream=Oversized()),
            httpx.Response(410, stream=Interrupted()),
            httpx.Response(501, content=b"not json"),
        ]
    )
    async with LogClient(LOG, transport=httpx.MockTransport(lambda req: next(responses))) as log:
        with pytest.raises(ProtocolError, match="limit"):
            await log.get_status_token(ID)
        assert len(await log.get_status_token(ID)) == MAX_TOKEN
        with pytest.raises(ProtocolError, match="limit"):
            await log.get_receipt(ID)
        for _ in range(2):
            with pytest.raises(Gone):
                await log.get_status_token(ID)
        with pytest.raises(APIError) as exc:
            await log.get_status_token(ID)
        assert exc.value.status_code == 501


async def test_tile_index_encodings() -> None:
    paths = []

    def handle(req: httpx.Request) -> httpx.Response:
        paths.append(req.url.path)
        if req.url.path == "/tile/entries/000.p/1":
            return httpx.Response(200, content=b"entry")
        if req.url.path == "/tile/2/1234067.p/8":
            return httpx.Response(200, content=b"hashes")
        if req.url.path == "/tile/entries/001":
            return httpx.Response(503)
        return httpx.Response(404)

    async with LogClient(LOG, transport=httpx.MockTransport(handle)) as log:
        assert await log.get_entry_tile(0, width=1) == b"entry"
        assert await log.get_tile(2, 1234067, width=8) == b"hashes"
        with pytest.raises(APIError) as absent:
            await log.get_tile(0, 999)
        assert absent.value.status_code == 404
        with pytest.raises(APIError) as busy:
            await log.get_entry_tile(1)
        assert busy.value.status_code == 503
    assert paths == [
        "/tile/entries/000.p/1",
        "/tile/2/x001/x234/067.p/8",
        "/tile/2/1234067.p/8",
        "/tile/0/999",
        "/tile/entries/001",
    ]


async def test_single_leaf_badge_can_omit_empty_path() -> None:
    proof: dict[str, Any] = {"leafIndex": 0, "treeSize": 1, "leafHash": "00", "rootHash": "AA=="}
    badge = {**envelope(EVENT, "ACTIVE"), "merkleProof": proof}
    async with LogClient(
        LOG, transport=httpx.MockTransport(lambda _: httpx.Response(200, json=badge))
    ) as log:
        value = (await log.get_badge(ID)).merkle_proof
        assert value and value.path == () and value.to_wire() == proof
        proof["path"] = []
        assert (await log.get_badge(ID)).to_wire()["merkleProof"] == proof
        proof["path"] = None
        with pytest.raises(ProtocolError):
            await log.get_badge(ID)
        del proof["path"]
        proof["treeSize"] = 2
        with pytest.raises(ProtocolError):
            await log.get_badge(ID)
