"""Core Middleware for Request Tracking, Timing, and Rate Limiting."""

import logging
import time
from collections import OrderedDict
from collections.abc import Callable
from uuid import uuid4

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.core.observability import emit
from backend.app.core.request_logging import failure_diagnostics, safe_request_id

logger = logging.getLogger("sqlshield.middleware")


class RequestIDAndTimingMiddleware(BaseHTTPMiddleware):
    """Generates unique Request IDs and tracks end-to-end processing latency."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Accept only bounded correlation identifiers, never arbitrary log text.
        request_id = safe_request_id(request.headers.get("X-Request-ID"))
        request.state.request_id = request_id
        request.state.telemetry_id = uuid4()

        start_time = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            emit(
                "api_request",
                request=request,
                failure="unexpected",
                latency_ms=min(60000, max(0, int((time.perf_counter() - start_time) * 1000))),
            )
            raise
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        emit("api_request", request=request, latency_ms=min(60000, max(0, int(elapsed_ms))))
        kind = {401: "authentication_failure", 403: "authorization_failure", 422: "validation_failure"}.get(
            response.status_code
        )
        if kind:
            emit(kind, request=request)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.2f}"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if (
            request.headers.get("Authorization")
            or request.headers.get("X-SQLShield-Service-Key")
            or "/auth/" in request.url.path
        ):
            response.headers["Cache-Control"] = "no-store"
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """In-memory sliding window rate limiter per client IP address.

    Exempts platform health and readiness probes from rate limiting.
    """

    def __init__(
        self,
        app,
        requests_per_minute: int = 120,
        window_seconds: float = 60.0,
        enabled: bool = True,
        max_clients: int = 10000,
    ):
        super().__init__(app)
        self.requests_per_minute = requests_per_minute
        self.window_seconds = window_seconds
        self.enabled = enabled
        if type(max_clients) is not int or not 1 <= max_clients <= 100000:
            raise ValueError("Invalid rate-limit capacity")
        self.max_clients = max_clients
        self._request_history = OrderedDict()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if not self.enabled:
            return await call_next(request)

        # Do not rate limit health or readiness probes
        path = request.url.path
        if path.endswith("/health") or path.endswith("/ready") or path == "/":
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window_start = now - self.window_seconds

        # Prune requests older than the rate limiting window
        # Ordered by last access. Prune expired identities; never evict live clients
        # to admit a new identity, which would allow rate-limit state churn.
        while self._request_history:
            oldest = next(iter(self._request_history))
            if self._request_history[oldest][-1] > window_start:
                break
            self._request_history.popitem(last=False)
        if client_ip not in self._request_history and len(self._request_history) >= self.max_clients:
            return JSONResponse({"detail": "Request capacity unavailable"}, status_code=503)
        history = [ts for ts in self._request_history.get(client_ip, []) if ts > window_start]
        self._request_history[client_ip] = history
        self._request_history.move_to_end(client_ip)

        if len(history) >= self.requests_per_minute:
            logger.warning("Rate limit exceeded: %s", failure_diagnostics("rate_limit", request=request))
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "error": "Too Many Requests",
                    "detail": f"Rate limit exceeded: maximum {self.requests_per_minute} requests per minute.",
                    "message": f"Rate limit exceeded: maximum {self.requests_per_minute} requests per minute.",
                    "retry_after_seconds": int(self.window_seconds),
                },
                headers={"Retry-After": str(int(self.window_seconds))},
            )

        self._request_history[client_ip].append(now)
        return await call_next(request)
