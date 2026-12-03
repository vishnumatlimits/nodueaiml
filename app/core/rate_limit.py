"""In-memory sliding-window rate limiter (per client IP). Use Redis if you scale past one process."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import Request

from .config import get_settings


class RateLimited(Exception):
    def __init__(self, message: str):
        self.message = message


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window: int) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")


def rate_limit(kind: str, message: str):
    def dependency(request: Request) -> None:
        cfg = get_settings()
        limit = cfg.login_rate_limit if kind == "login" else cfg.sso_rate_limit
        if not limiter.check(f"{kind}:{client_ip(request)}", limit, cfg.rate_limit_window_seconds):
            raise RateLimited(message)
    return dependency


login_rate_limit = rate_limit("login", "Too many login attempts. Please wait 10 minutes and try again.")
sso_rate_limit = rate_limit("sso", "Too many Microsoft SSO attempts. Please wait 10 minutes and try again.")
