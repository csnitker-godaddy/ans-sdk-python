"""Atomic DPoP single-use protection. Share a store across all replicas for an authority."""

import heapq
from threading import Lock
from typing import Protocol

from .errors import InvalidInput, ReplayError


class ReplayStore(Protocol):
    async def consume(self, digest: bytes, *, expires_at: int, now: int) -> bool:
        """Atomically insert if absent, retaining through expires_at. Return True only on insert."""
        ...


class MemoryReplayStore:
    """Bounded, process-local replay protection for a single replica."""

    def __init__(self, capacity: int = 10_000) -> None:
        if capacity < 1:
            raise InvalidInput("replay capacity must be positive")
        self._capacity = capacity
        self._seen: set[bytes] = set()
        self._expiry: list[tuple[int, bytes]] = []
        self._lock = Lock()

    def __len__(self) -> int:
        return len(self._seen)

    async def consume(self, digest: bytes, *, expires_at: int, now: int) -> bool:
        if len(digest) != 32 or expires_at <= now:
            raise ReplayError("invalid replay key or retention")
        with self._lock:
            while self._expiry and self._expiry[0][0] < now:
                _, old = heapq.heappop(self._expiry)
                self._seen.remove(old)
            if digest in self._seen:
                return False
            if len(self._seen) >= self._capacity:
                raise ReplayError("replay store at capacity")
            self._seen.add(digest)
            heapq.heappush(self._expiry, (expires_at, digest))
            return True
