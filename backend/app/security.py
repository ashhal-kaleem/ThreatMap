"""
Rate limiting for ThreatMap Lite.

In-memory sliding window per client IP; stricter bucket for uploads.
Adequate for a single-process deployment; use a shared store (Redis)
behind multiple workers or a reverse-proxy limit in larger deployments.

Note: there is deliberately no authentication — this is a local
single-analyst tool. Do not expose it to untrusted networks without
adding auth (and tenant authorization) first.
"""

import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Request, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from backend.app import config


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window per-IP limit; stricter bucket for uploads."""

    def __init__(self, app):
        super().__init__(app)
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = Lock()

    def _limited(self, bucket: str, limit: int) -> bool:
        if limit <= 0:
            return False
        now = time.monotonic()
        with self._lock:
            q = self._hits[bucket]
            while q and q[0] <= now - 60:
                q.popleft()
            if len(q) >= limit:
                return True
            q.append(now)
            return False

    async def dispatch(self, request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)
        client = request.client.host if request.client else "unknown"
        if request.method == "POST" and request.url.path in {
            "/reports/upload",
            "/reports/behavior-analysis",
        }:
            bucket, limit = f"upload:{client}", config.UPLOAD_RATE_LIMIT_PER_MINUTE
        else:
            bucket, limit = f"api:{client}", config.RATE_LIMIT_PER_MINUTE
        if self._limited(bucket, limit):
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Try again in a minute."},
                headers={"Retry-After": "60"},
            )
        return await call_next(request)
