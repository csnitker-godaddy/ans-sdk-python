"""Public Transparency Log HTTPS reads. These requests never use RA credentials."""

import re
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import datetime
from typing import Literal, TypeVar
from urllib.parse import urlsplit
from uuid import UUID

from ._http import Client, Params, resource_id
from .checkpoint import MAX_CHECKPOINT
from .discovery import BadgeRecord
from .errors import APIError, InvalidInput, ProtocolError, VerificationError
from .events import (
    Audit,
    Badge,
    Checkpoint,
    CheckpointHistory,
    IdentityBadge,
    LinkedAgents,
    LinkedAgentView,
    LinkedIdentities,
    LinkedIdentityView,
)
from .names import ANSName
from .scitt import MAX_RECEIPT, MAX_TOKEN, TOKEN_TYPE

RECEIPT_TYPE = "application/scitt-receipt+cose"


def _page(limit: int, offset: int, maximum: int = 200) -> Params:
    if type(limit) is not int or type(offset) is not int or not 1 <= limit <= maximum or offset < 0:
        raise InvalidInput(f"limit must be 1..{maximum} and offset nonnegative")
    return [("limit", str(limit)), ("offset", str(offset))]


P = TypeVar("P")
T = TypeVar("T")


async def _items(
    fetch: Callable[[int], Awaitable[P]], rows: Callable[[P], tuple[T, ...]], limit: int
) -> AsyncIterator[T]:
    offset = 0
    while True:
        page = await fetch(offset)
        batch = rows(page)
        for row in batch:
            yield row
        offset += len(batch)
        if len(batch) < limit or (
            isinstance(page, (LinkedAgents, LinkedIdentities)) and offset >= page.total
        ):
            return


def _agent(agent_id: UUID | str) -> str:
    return f"/v1/agents/{resource_id(agent_id)}"


def _identity(identity_id: UUID | str) -> str:
    return f"/v1/identities/{resource_id(identity_id)}"


class LogClient(Client):
    """One explicitly trusted HTTPS log origin. Never construct it from DNS data."""

    @property
    def origin(self) -> str:
        return str(self._http.base_url).rstrip("/")

    def badge_id(self, record: BadgeRecord) -> str:
        """Check the entire DNS-selected URL before sending any request."""
        try:
            url = urlsplit(record.url)
            host = self._http.base_url
            match = re.fullmatch("/v1/agents/([a-fA-F0-9-]{36})", url.path)
            if (
                url.scheme != "https"
                or url.hostname != host.host
                or url.username is not None
                or (url.port if url.port is not None else 443) != (host.port or 443)
                or not match
                or "?" in record.url
                or "#" in record.url
                or not record.url.isascii()
                or any(ord(c) <= 32 for c in record.url)
            ):
                raise ValueError
            return resource_id(match[1])
        except ValueError as exc:
            raise VerificationError("untrusted TL origin or invalid badge URL") from exc

    async def fetch_badge(self, record: BadgeRecord, *, host: str) -> Badge:
        """Bind DNS selection to the signed event before using a badge."""
        badge = await self.get_badge(self.badge_id(record))
        if badge.payload.producer.event.name != ANSName(host, record.version):
            raise VerificationError("badge version or host differs from DNS selection")
        return badge

    async def get_badge(self, agent_id: UUID | str) -> Badge:
        badge = await self._json("GET", _agent(agent_id), Badge)
        if str(badge.payload.producer.event.ans_id) != resource_id(agent_id):
            raise VerificationError("badge agent identifier mismatch")
        return badge

    async def get_audit(
        self, agent_id: UUID | str, *, limit: int = 50, offset: int = 0
    ) -> Audit[Badge]:
        return await self._json(
            "GET", f"{_agent(agent_id)}/audit", Audit[Badge], params=_page(limit, offset)
        )

    def iter_audit(self, agent_id: UUID | str, *, limit: int = 50) -> AsyncIterator[Badge]:
        return _items(
            lambda offset: self.get_audit(agent_id, limit=limit, offset=offset),
            lambda page: page.records,
            limit,
        )

    async def get_receipt(self, agent_id: UUID | str) -> bytes:
        return await self._request(
            "GET", f"{_agent(agent_id)}/receipt", accept=RECEIPT_TYPE, limit=MAX_RECEIPT
        )

    async def get_status_token(self, agent_id: UUID | str) -> bytes:
        return await self._request(
            "GET", f"{_agent(agent_id)}/status-token", accept=TOKEN_TYPE, limit=MAX_TOKEN
        )

    async def get_identity_badge(self, identity_id: UUID | str) -> IdentityBadge:
        badge = await self._json("GET", _identity(identity_id), IdentityBadge)
        if str(badge.payload.producer.event.identity_id) != resource_id(identity_id):
            raise VerificationError("identity badge identifier mismatch")
        return badge

    async def get_identity_audit(
        self, identity_id: UUID | str, *, limit: int = 50, offset: int = 0
    ) -> Audit[IdentityBadge]:
        return await self._json(
            "GET",
            f"{_identity(identity_id)}/audit",
            Audit[IdentityBadge],
            params=_page(limit, offset),
        )

    def iter_identity_audit(
        self, identity_id: UUID | str, *, limit: int = 50
    ) -> AsyncIterator[IdentityBadge]:
        return _items(
            lambda offset: self.get_identity_audit(identity_id, limit=limit, offset=offset),
            lambda page: page.records,
            limit,
        )

    async def get_identity_receipt(self, identity_id: UUID | str) -> bytes:
        return await self._request(
            "GET", f"{_identity(identity_id)}/receipt", accept=RECEIPT_TYPE, limit=MAX_RECEIPT
        )

    async def get_identity_agents(
        self, identity_id: UUID | str, *, limit: int = 50, offset: int = 0
    ) -> LinkedAgents:
        return await self._json(
            "GET", f"{_identity(identity_id)}/agents", LinkedAgents, params=_page(limit, offset)
        )

    async def get_agent_identities(
        self, agent_id: UUID | str, *, limit: int = 50, offset: int = 0
    ) -> LinkedIdentities:
        return await self._json(
            "GET", f"{_agent(agent_id)}/identities", LinkedIdentities, params=_page(limit, offset)
        )

    async def get_agent_identity_history(
        self, agent_id: UUID | str, *, limit: int = 50, offset: int = 0
    ) -> Audit[IdentityBadge]:
        return await self._json(
            "GET",
            f"{_agent(agent_id)}/identities/history",
            Audit[IdentityBadge],
            params=_page(limit, offset),
        )

    def iter_identity_agents(
        self, identity_id: UUID | str, *, limit: int = 50
    ) -> AsyncIterator[LinkedAgentView]:
        return _items(
            lambda offset: self.get_identity_agents(identity_id, limit=limit, offset=offset),
            lambda page: page.agents,
            limit,
        )

    def iter_agent_identities(
        self, agent_id: UUID | str, *, limit: int = 50
    ) -> AsyncIterator[LinkedIdentityView]:
        return _items(
            lambda offset: self.get_agent_identities(agent_id, limit=limit, offset=offset),
            lambda page: page.identities,
            limit,
        )

    def iter_agent_identity_history(
        self, agent_id: UUID | str, *, limit: int = 50
    ) -> AsyncIterator[IdentityBadge]:
        return _items(
            lambda offset: self.get_agent_identity_history(agent_id, limit=limit, offset=offset),
            lambda page: page.records,
            limit,
        )

    async def get_root_keys(self) -> str:
        try:
            data = await self._request("GET", "/root-keys", accept="text/plain", limit=1024 * 1024)
            return data.decode("utf-8")
        except UnicodeError as exc:
            raise ProtocolError("invalid root key text") from exc

    async def get_checkpoint_note(self) -> bytes:
        return await self._request("GET", "/checkpoint", accept="text/plain", limit=MAX_CHECKPOINT)

    async def get_checkpoint(self) -> Checkpoint:
        return await self._json("GET", "/v1/log/checkpoint", Checkpoint)

    async def get_checkpoint_history(
        self,
        *,
        limit: int = 10,
        offset: int = 0,
        from_size: int | None = None,
        to_size: int | None = None,
        since: datetime | None = None,
        order: Literal["ASC", "DESC"] = "DESC",
    ) -> CheckpointHistory:
        params = _page(limit, offset, maximum=100)
        if order not in ("ASC", "DESC"):
            raise InvalidInput("expected ASC or DESC")
        for key, value in (("fromSize", from_size), ("toSize", to_size)):
            if value is not None:
                if type(value) is not int or not 1 <= value < 2**63:
                    raise InvalidInput("checkpoint size must be a positive int64")
                params.append((key, str(value)))
        if since is not None:
            if since.tzinfo is None:
                raise InvalidInput("expected a timezone-aware instant")
            params.append(("since", since.isoformat()))
        params.append(("order", order))
        return await self._json(
            "GET", "/v1/log/checkpoint/history", CheckpointHistory, params=params
        )

    async def iter_checkpoint_history(
        self,
        *,
        limit: int = 10,
        from_size: int | None = None,
        to_size: int | None = None,
        since: datetime | None = None,
        order: Literal["ASC", "DESC"] = "DESC",
    ) -> AsyncIterator[Checkpoint]:
        offset = 0
        while True:
            page = await self.get_checkpoint_history(
                limit=limit,
                offset=offset,
                from_size=from_size,
                to_size=to_size,
                since=since,
                order=order,
            )
            for checkpoint in page.checkpoints:
                yield checkpoint
            next_offset = page.pagination.next_offset
            if next_offset is None:
                return
            if next_offset <= offset:
                raise ProtocolError("checkpoint nextOffset did not advance")
            offset = next_offset

    async def get_schema(self, version: Literal["V0", "V1", "V2"]) -> dict[str, object]:
        if version not in ("V0", "V1", "V2"):
            raise InvalidInput("unsupported log schema")
        return await self._json("GET", f"/v1/log/schema/{version}", dict[str, object])

    async def get_tile(self, level: int, index: int, *, width: int | None = None) -> bytes:
        if type(level) is not int or level < 0:
            raise InvalidInput("invalid tile level")
        return await self._get_tile(str(level), index, width)

    async def get_entry_tile(self, index: int, *, width: int | None = None) -> bytes:
        return await self._get_tile("entries", index, width)

    async def _get_tile(self, level: str, index: int, width: int | None) -> bytes:
        if type(index) is not int or index < 0:
            raise InvalidInput("invalid tile index")
        if width is not None and (type(width) is not int or not 1 <= width <= 255):
            raise InvalidInput("invalid partial tile width")
        suffix = "" if width is None else f".p/{width}"
        # ANS-4 uses C2SP triplets. The OpenAPI template also describes a single integer.
        high, low = divmod(index, 1000)
        path = f"{low:03d}"
        while high:
            high, group = divmod(high, 1000)
            path = f"x{group:03d}/{path}"
        try:
            return await self._request(
                "GET", f"/tile/{level}/{path}{suffix}", accept="application/octet-stream"
            )
        except APIError as exc:
            if exc.status_code != 404 or path == str(index):
                raise
            return await self._request(
                "GET", f"/tile/{level}/{index}{suffix}", accept="application/octet-stream"
            )
