import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest
from artifacts import CALLER, KEYS, NOW, binary, key_line, token_with

from ans_sdk.errors import (
    APIError,
    ExpiredToken,
    Gone,
    InactiveAgent,
    UnknownKey,
    VerificationError,
)
from ans_sdk.headers import Artifacts
from ans_sdk.keys import RootKeys, parse_key
from ans_sdk.log import LogClient
from ans_sdk.names import ANSName
from ans_sdk.refresh import ArtifactSupplier, KeyRefresher

LOG = "https://log.example"
NAME = ANSName("agent.example.com", "1.2.3")
AGENT_ID = "550e8400-e29b-41d4-a716-446655440000"
TOKEN = binary(CALLER, "statusToken")
RECEIPT = binary(CALLER, "receipt")


async def test_key_refresh_concurrent_cooldown_failure_and_additive() -> None:
    now = 0
    first, new = key_line(1), key_line(2)
    keys = RootKeys(first)
    error = UnknownKey(parse_key(new).kid)
    hits: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        hits.append(req.url.path)
        if len(hits) == 1:
            return httpx.Response(503)
        return httpx.Response(200, text=new)

    async with LogClient(LOG, transport=httpx.MockTransport(handler)) as log:
        refresh = KeyRefresher(log, keys, monotonic=lambda: now)
        with pytest.raises(APIError):
            await refresh.refresh_unknown(error)
        assert keys.get(parse_key(first).kid) == parse_key(first)
        now = 299
        with pytest.raises(UnknownKey):
            await refresh.refresh_unknown(error)
        now = 300
        await asyncio.gather(*(refresh.refresh_unknown(error) for _ in range(20)))
        assert keys.get(error.kid) == parse_key(new)
        assert keys.get(parse_key(first).kid) == parse_key(first)
        assert hits == ["/root-keys", "/root-keys"]


async def test_supplier_initial_pending_midlife_and_seal(monkeypatch: pytest.MonkeyPatch) -> None:
    now = NOW
    hits: list[str] = []
    pending = asyncio.Event()
    delay = AsyncMock()
    monkeypatch.setattr(asyncio, "sleep", delay)

    def handler(req: httpx.Request) -> httpx.Response:
        hits.append(req.url.path.split("/")[-1])
        if hits[-1] == "status-token":
            return httpx.Response(200, content=TOKEN)
        if hits.count("receipt") == 1:
            return httpx.Response(503, headers={"Retry-After": "12"})
        if hits.count("receipt") == 3:
            pending.set()
        return httpx.Response(200, content=RECEIPT)

    async with LogClient(LOG, transport=httpx.MockTransport(handler)) as log:
        supplier = ArtifactSupplier(log, AGENT_ID, NAME, KEYS, clock=lambda: now)
        with pytest.raises(VerificationError):
            supplier.headers()
        async with supplier:
            delay.assert_awaited_once_with(12)
            assert supplier._delay() == 1800
            for _ in range(5):
                assert Artifacts.from_headers(supplier.headers()) == Artifacts(RECEIPT, TOKEN)
            assert hits == ["status-token", "receipt"] * 2
            await supplier.refresh()
            assert hits[-1] == "status-token" and len(hits) == 5
            supplier.notify_sealed()
            await asyncio.wait_for(pending.wait(), 2)
            assert hits[-2:] == ["status-token", "receipt"]
            now += 3601
            with pytest.raises(ExpiredToken):
                supplier.current()
        with pytest.raises(VerificationError):
            supplier.headers()


async def test_refresh_error_policy() -> None:
    replies = iter(
        [
            httpx.Response(200, content=TOKEN),
            httpx.Response(200, content=RECEIPT),
            httpx.Response(503),
            httpx.Response(410),
            httpx.Response(200, content=TOKEN),
            httpx.Response(200, content=RECEIPT),
            httpx.Response(200, content=token_with({2: "REVOKED"})),
            httpx.Response(501),
        ]
    )
    async with LogClient(LOG, transport=httpx.MockTransport(lambda req: next(replies))) as log:
        supplier = ArtifactSupplier(log, AGENT_ID, NAME, KEYS, clock=lambda: NOW)
        await supplier.refresh()
        with pytest.raises(APIError):
            await supplier.refresh()
        assert supplier.current()[0].status_token == TOKEN
        with pytest.raises(Gone):
            await supplier.refresh()
        with pytest.raises(VerificationError):
            supplier.current()
        await supplier.refresh()
        with pytest.raises(InactiveAgent):
            await supplier.refresh()
        with pytest.raises(VerificationError):
            supplier.current()
        with pytest.raises(APIError):
            await supplier.refresh()
        with pytest.raises(VerificationError, match="disabled"):
            await supplier.refresh()


async def test_wrong_agent_not_installed() -> None:
    replies = iter([httpx.Response(200, content=TOKEN), httpx.Response(200, content=RECEIPT)])
    async with LogClient(LOG, transport=httpx.MockTransport(lambda req: next(replies))) as log:
        supplier = ArtifactSupplier(
            log, AGENT_ID, ANSName(NAME.host, "2.0.0"), KEYS, clock=lambda: NOW
        )
        with pytest.raises(VerificationError, match="another agent"):
            await supplier.refresh()
        with pytest.raises(VerificationError):
            supplier.headers()
