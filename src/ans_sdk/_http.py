"""Shared HTTPS transport. The clients own independent connection pools."""

import json
import math
import re
from types import TracebackType
from typing import Self, TypeVar
from uuid import UUID

import httpx
from pydantic import TypeAdapter, ValidationError

from .errors import APIError, Gone, InvalidInput, ProtocolError, TransportError
from .models import Request

T = TypeVar("T")
Params = list[tuple[str, str]]


def resource_id(value: UUID | str) -> str:
    try:
        return str(UUID(str(value)))
    except ValueError as exc:
        raise InvalidInput("expected a UUID path segment") from exc


async def _read_limited(response: httpx.Response, limit: int) -> bytes:
    data = bytearray()
    async for chunk in response.aiter_bytes():
        if len(data) + len(chunk) > limit:
            raise ProtocolError("response exceeds size limit")
        data.extend(chunk)
    return bytes(data)


class Client:
    def __init__(
        self,
        origin: str,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise InvalidInput("expected a positive, finite timeout")
        if not re.fullmatch(r"https://[^/@?#%\\\s]+/?", origin, re.IGNORECASE):
            raise InvalidInput("expected an HTTPS origin without a path, query or credentials")
        try:
            url = httpx.URL(origin)
        except (httpx.InvalidURL, ValueError) as exc:
            raise InvalidInput("invalid HTTPS origin") from exc
        if (
            not url.host
            or origin.rstrip("/").endswith(":")
            or (url.port is not None and not 1 <= url.port <= 65535)
        ):
            raise InvalidInput("invalid host or port")
        self._http = httpx.AsyncClient(
            base_url=url,
            transport=transport,
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
        )

    async def __aenter__(self) -> Self:
        await self._http.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Params | None = None,
        body: Request | None = None,
        accept: str = "application/json",
        limit: int | None = None,
    ) -> bytes:
        try:
            async with self._http.stream(
                method,
                path,
                params=tuple(params) if params else None,
                json=body.to_wire() if body is not None else None,
                headers={"Accept": accept, "Accept-Encoding": "identity"},
            ) as response:
                if response.is_success:
                    if limit is None:
                        return await response.aread()
                    return await _read_limited(response, limit)
                try:
                    error = json.loads(await _read_limited(response, 64 * 1024))
                except (ValueError, RecursionError, ProtocolError, httpx.HTTPError):
                    error = {}
                cls = Gone if response.status_code == 410 else APIError
                raise cls(
                    response.status_code,
                    error if isinstance(error, dict) else {},
                    response.headers.get("Retry-After"),
                )
        except httpx.HTTPError as exc:
            raise TransportError(f"{method} {path} failed") from exc

    async def _json(
        self,
        method: str,
        path: str,
        model: type[T],
        *,
        params: Params | None = None,
        body: Request | None = None,
    ) -> T:
        response = await self._request(method, path, params=params, body=body)
        try:
            return TypeAdapter(model).validate_json(response, strict=True, by_name=False)
        except ValidationError as exc:
            raise ProtocolError(f"invalid {method} {path} response") from exc
