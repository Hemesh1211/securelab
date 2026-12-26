"""Thread-safe in-memory sliding-window rate limiter for SecureLab APIs."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Tracks per-client request timestamps inside a rolling time window."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int, int, int]:
        """Return (allowed, remaining, reset_seconds, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                oldest = bucket[0]
                retry_after = max(1, int((oldest + self.window_seconds) - now) + 1)
                return False, 0, retry_after, retry_after

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            oldest = bucket[0]
            reset_in = max(1, int((oldest + self.window_seconds) - now))
            return True, remaining, reset_in, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
