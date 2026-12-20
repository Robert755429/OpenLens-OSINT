import threading
import time
from collections import defaultdict, deque
from app.core.errors import RateLimitExceededError


class InMemoryRateLimiter:
    """Rate limiter sliding-window in memoria per singolo IP client (senza dipendenze esterne)."""

    def __init__(self, max_requests: int = 20, window_seconds: int = 60) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = client_key.strip() or "unknown"

        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()

            if len(q) >= self.max_requests:
                retry_after = max(1, int(q[0] + self.window_seconds - now) + 1)
                raise RateLimitExceededError(retry_after=retry_after)

            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
