"""Sliding-window rate limiter. Uses Redis when configured, memory otherwise."""
from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque

from onx.config import get_settings

log = logging.getLogger("onx.ratelimit")


class RateLimiter:
    def __init__(self) -> None:
        self._mem: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()
        self._redis = None
        url = get_settings().redis_url
        if url:
            try:
                from onx.core import redisconn
                self._redis = redisconn.client(url, socket_timeout=0.5, socket_connect_timeout=0.5)
                self._redis.ping()
            except Exception:
                self._redis = None

    def hit(self, key: str, limit: int, window: int = 60) -> bool:
        """Register a hit; return True when allowed."""
        now = time.time()
        if self._redis is not None:
            try:
                rk = f"onx:rl:{key}:{int(now // window)}"
                n = self._redis.incr(rk)
                if n == 1:
                    self._redis.expire(rk, window + 1)
                return n <= limit
            except Exception as exc:
                log.warning("rate limiter: Redis error (%s), using local counters", exc)
        with self._lock:
            q = self._mem[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._mem.clear()


limiter = RateLimiter()
