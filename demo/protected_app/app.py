"""Fail-closed catalog endpoint. No main backend lifespan, sessions or models."""

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.app.core.request_logging import install_server_error_filter
from demo.protected_app.catalog import Catalog
from demo.protected_app.config import DemoSettings
from demo.protected_app.gateway import Action, Gateway
from sqlshield_gateway import DetectionClient, Protection, ProtectionDenied

logger = logging.getLogger("sqlshield.demo")
STATIC = Path(__file__).resolve().parent / "static"


class SearchInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    search: str = Field(min_length=1, max_length=256)

    @field_validator("search")
    @classmethod
    def nonempty(cls, value):
        if not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Invalid search text")
        return value


class RequestBoundary:
    """Bound the actual incoming body before FastAPI parses it, not just Content-Length."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope["method"] == "POST":
            headers = dict(scope.get("headers", []))
            if (
                headers.get(b"content-type", b"").split(b";", 1)[0].lower() != b"application/json"
                or headers.get(b"content-encoding", b"identity") != b"identity"
            ):
                await JSONResponse({"error": "JSON requests required"}, status_code=415)(scope, receive, send)
                return
            body = bytearray()
            import asyncio

            try:
                async with asyncio.timeout(3):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        if len(body) + len(message.get("body", b"")) > 2048:
                            await JSONResponse({"error": "Request too large"}, status_code=413)(scope, receive, send)
                            return
                        body.extend(message.get("body", b""))
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                await JSONResponse({"error": "Request timed out"}, status_code=408)(scope, receive, send)
                return

            async def buffered_receive():
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            receive = buffered_receive

        async def safe_send(message):
            if message["type"] == "http.response.start":
                message["headers"] = list(message.get("headers", [])) + [
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (
                        b"content-security-policy",
                        b"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                    ),
                    (b"referrer-policy", b"no-referrer"),
                ]
            await send(message)

        await self.app(scope, receive, safe_send)


def create_app(
    settings: DemoSettings | None = None,
    *,
    gateway: Gateway | None = None,
    catalog: Catalog | None = None,
    event_sink=None,
    required_audit=None,
):
    settings = settings or DemoSettings.from_environment()
    gateway = gateway or Gateway(settings)
    catalog = catalog or Catalog(settings.database_path)
    protection = Protection(gateway, event_sink=event_sink, required_audit=required_audit)

    @asynccontextmanager
    async def lifespan(app):
        # Test doubles own no HTTP pool. Concrete clients have an explicit lifetime.
        if issubclass(type(gateway), DetectionClient):
            async with protection.lifespan(app):
                yield
        else:
            yield

    install_server_error_filter()
    app = FastAPI(
        title="SQLShield protected catalog demo",
        debug=False,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(RequestBoundary)
    hosts = ["127.0.0.1", "localhost"]
    if settings.environment == "testing":
        hosts.append("testserver")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def index():
        return HTMLResponse((STATIC / "index.html").read_text(encoding="utf-8"))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return JSONResponse({"error": "Invalid search request"}, status_code=422)

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        event_id = str(uuid4())
        logger.error("Protected demo failure: %s", {"event": "demo_failure", "event_id": event_id})
        return JSONResponse(
            {
                "error": "Protected operation unavailable",
                "event_id": event_id,
                "outcome": "UNAVAILABLE",
                "decision": None,
                "executed": None,
                "results": [],
                "explanation": "No verified result is available; execution status is unknown. Do not automatically retry.",
            },
            status_code=503,
        )

    @app.post("/api/search")
    async def search(request: Request, payload: SearchInput):
        try:
            async with protection.authorize(request, payload.search) as context:
                verdict = context.verdict
                # The SDK passes the exact inspected input to this one-shot callback.
                results = await context.execute(request, catalog.search)
        except ProtectionDenied as error:
            verdict = error.verdict
            results = []
        event_id = verdict.correlation_id
        logger.info(
            "Protected decision: %s",
            {
                "event_id": event_id,
                "event": "catalog_gate",
                "outcome": verdict.action.value,
                "decision": verdict.decision.value if verdict.decision else None,
                "monitoring": verdict.decision == "MONITOR",
            },
        )
        status = {Action.PERMIT: 200, Action.DENY: 403, Action.HOLD: 409, Action.UNAVAILABLE: 503}[verdict.action]
        explanation = {
            Action.PERMIT: "Healthy detector decision permitted a parameterized catalog search.",
            Action.DENY: "Search rejected; the protected database operation was not executed.",
            Action.HOLD: "Search held for review; no automatic approval or database execution.",
            Action.UNAVAILABLE: "Detector unavailable or degraded; the database operation was not executed.",
        }[verdict.action]
        return JSONResponse(
            {
                "event_id": event_id,
                "decision": verdict.decision.value if verdict.decision else None,
                "outcome": verdict.action.value,
                "executed": verdict.action is Action.PERMIT,
                "explanation": explanation,
                "results": results,
            },
            status_code=status,
        )

    return app
