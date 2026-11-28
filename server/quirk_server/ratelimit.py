"""In-memory sliding-window rate limiter (per process)."""

from __future__ import annotations

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_gc = time.monotonic()

    def allow(self, key: str, limit: int, window_secs: float) -> bool:
        """Records a hit for ``key``; False when ``limit`` hits already
        happened within the last ``window_secs``."""
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > window_secs:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if now - self._last_gc > 300:
                self._gc(now)
            return True

    def _gc(self, now: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] > 3600]:
            del self._hits[k]
        self._last_gc = now
