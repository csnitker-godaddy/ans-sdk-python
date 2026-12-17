"""Own-agent background refresh. Header reads never perform I/O."""

import asyncio
import logging
import time
from collections.abc import Callable
from contextlib import suppress
from types import TracebackType
from typing import Self
from uuid import UUID

from .errors import ANSError, APIError, ExpiredToken, InactiveAgent, UnknownKey, VerificationError
from .headers import Artifacts
from .keys import RootKeys
from .log import LogClient
from .names import ANSName
from .verify import Evidence, verify_artifacts

_LOG = logging.getLogger(__name__)


class KeyRefresher:
    """Optional, rate-limited additive refresh for a configured log."""

    def __init__(
        self, log: LogClient, keys: RootKeys, *, monotonic: Callable[[], float] = time.monotonic
    ) -> None:
        self._log = log
        self.keys = keys
        self._clock = monotonic
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def refresh_unknown(self, error: UnknownKey) -> None:
        """Refresh once on an unknown kid. Retry verification against the updated snapshot."""
        async with self._lock:
            now = self._clock()
            if now >= self._next:
                self._next = now + 300
                self.keys.merge(await self._log.get_root_keys())
            self.keys.get(error.kid)


class ArtifactSupplier:
    """Start before serving. Refresh the receipt on a new seal and the token at midlife."""

    def __init__(
        self,
        log: LogClient,
        agent_id: UUID | str,
        name: ANSName,
        keys: RootKeys,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._log = log
        self._id = UUID(str(agent_id))
        self._name = name
        self._keys = keys
        self._clock = clock
        self._snapshot: tuple[Artifacts, Evidence] | None = None
        self._task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()
        self._changed = asyncio.Event()
        self._disabled = False

    async def __aenter__(self) -> Self:
        if self._task is not None:
            raise RuntimeError("supplier already running")
        try:
            await self.refresh(new_event=True)
        except APIError as exc:
            if exc.status_code != 503 or not exc.retry_after or not exc.retry_after.isdecimal():
                raise
            await asyncio.sleep(float(exc.retry_after))
            await self.refresh(new_event=True)
        self._task = asyncio.create_task(self._run())
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        async with self._lock:
            self._snapshot = None
            self._changed.clear()

    def current(self) -> tuple[Artifacts, Evidence]:
        if self._snapshot is None:
            raise VerificationError("no current SCITT artifacts")
        _, evidence = self._snapshot
        if not evidence.token.iat <= self._clock() <= evidence.token.exp:
            raise ExpiredToken("no current status token")
        return self._snapshot

    def headers(self) -> dict[str, str]:
        return self.current()[0].headers()

    def notify_sealed(self) -> None:
        """Signal a new sealed event, e.g. after a completed rotation reaches the log."""
        self._changed.set()

    async def refresh(self, *, new_event: bool = False) -> None:
        """Fetch outside the request path. A terminal response immediately withdraws old data."""
        async with self._lock:
            if self._disabled:
                raise VerificationError("log has disabled status tokens")
            try:
                token = await self._log.get_status_token(self._id)
                if self._snapshot is None or new_event:
                    receipt = await self._log.get_receipt(self._id)
                else:
                    receipt = self._snapshot[0].receipt
                pair = Artifacts(receipt, token)
                evidence = verify_artifacts(pair, self._keys, now=self._clock())
                if evidence.token.agent_id != self._id or evidence.token.name != self._name:
                    raise VerificationError("log returned another agent's evidence")
                self._snapshot = pair, evidence
            except APIError as exc:
                if exc.status_code in (410, 501):
                    self._snapshot = None
                if exc.status_code == 501:
                    self._disabled = True
                raise
            except InactiveAgent:
                self._snapshot = None
                raise

    def _delay(self) -> float:
        if self._snapshot is None:
            return 30.0
        token = self._snapshot[1].token
        return max(1.0, (token.iat + token.exp) / 2 - self._clock())

    async def _run(self) -> None:
        delay = self._delay()
        new_event = False
        while not self._disabled:
            try:
                await asyncio.wait_for(self._changed.wait(), delay)
                self._changed.clear()
                new_event = True
            except TimeoutError:
                pass
            try:
                await self.refresh(new_event=new_event)
                new_event = False
                delay = self._delay()
            except ANSError as exc:
                _LOG.warning("artifact refresh failed: %s", exc)
                delay = 30.0
                if isinstance(exc, APIError) and exc.retry_after and exc.retry_after.isdecimal():
                    delay = max(1.0, float(exc.retry_after))
