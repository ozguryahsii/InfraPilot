"""Süreç içi kayan pencere sınırı. Tek API süreci varsayılır; çoklu kopyada ters vekilde de sınır koyun."""

import threading
import time
from collections import deque


class Limiter:
    def __init__(self, limit: int, window: float = 60) -> None:
        self.limit, self.window = limit, window
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 10_000:
                self._hits = {k: q for k, q in self._hits.items() if q and q[-1] > now - self.window}
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


login_limiter = Limiter(30)
write_limiter = Limiter(120)
