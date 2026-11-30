"""SQLShield Backend Application Entrypoint.

Provides modular FastAPI routing, lifecycle management, security middleware,
and exception handling for the SQLShield Detection and Prevention Platform.
"""

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app import __version__
from backend.app.api.v1 import api_v1_router
from backend.app.core.config import settings
from backend.app.core.middleware import (
    RateLimitMiddleware,
    RequestIDAndTimingMiddleware,
)
from backend.app.core.monitoring_boundary import MonitoringBodyLimitMiddleware
from backend.app.core.request_logging import (
    install_server_error_filter,
    request_diagnostics,
    safe_error_detail,
    safe_request_id,
    validation_diagnostics,
)
from backend.app.services.detection_service import get_detection_service

# Configure structured logging
logging.basicConfig(
    level=logging.INFO if not settings.DEBUG else logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("sqlshield.main")
install_server_error_filter()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager for model loading, database bootstrap, and cleanup."""
    logger.info("Starting SQLShield Detection & Prevention Platform v%s", __version__)
    logger.info("Environment: %s | Port: %s", settings.ENVIRONMENT, settings.BACKEND_PORT)
    logger.info("Configured CORS Origins: %s", settings.CORS_ORIGINS)

    # Initialize ML models and rule engines once at application startup
    detection_service = get_detection_service()
    try:
        detection_service.initialize()
        logger.info("All detection components initialized. Platform readiness: %s", detection_service.is_ready)

        # Initialize and bootstrap database if connected
        from backend.app.db.init_db import init_db

        await init_db()  # Explicit bootstrap failures must abort startup.

        yield
    finally:
        import asyncio

        from backend.app.core.analysis import analysis_workload, password_workload
        from backend.app.db.session import async_engine

        drained = await analysis_workload.close()
        await password_workload.close()
        if drained:
            detection_service.shutdown()
        else:
            # Do not unload models while timed-out inference still uses them.
            logger.warning("Analysis shutdown deadline exceeded; process termination required")
        try:
            async with asyncio.timeout(5):
                await async_engine.dispose()
        except Exception:
            logger.warning("Database pool cleanup did not complete")


# OpenAPI metadata tags
openapi_tags = [
    {
        "name": "Health & Readiness",
        "description": "Liveness verification and granular component readiness probes.",
    },
    {
        "name": "Authentication",
        "description": "JWT authentication, token refresh rotation, and session management.",
    },
    {
        "name": "User Administration",
        "description": "User account provisioning, RBAC role management, and status controls.",
    },
    {
        "name": "Detection History",
        "description": "Persistent audit trail of SQL injection detection verdicts with privacy preservation.",
    },
    {
        "name": "Audit Logs",
        "description": "Immutable SOC security audit logging for administrative and authentication events.",
    },
    {
        "name": "Detection",
        "description": "Single-query and batch hybrid SQL injection detection and risk scoring.",
    },
    {
        "name": "Explainability",
        "description": "On-demand SHAP feature attribution on uncalibrated linear decision margin.",
    },
    {
        "name": "Rule Catalog",
        "description": "Public metadata for all 15 deterministic detection rules.",
    },
    {
        "name": "Model Information",
        "description": "Technical specifications, operating thresholds, and validation benchmarks.",
    },
    {
        "name": "Root",
        "description": "General platform information and entrypoint links.",
    },
]

# FastAPI Application Factory
app = FastAPI(
    title=settings.PROJECT_NAME,
    version=__version__,
    description=(
        "**SQLShield** is an enterprise-grade cybersecurity platform combining "
        "supervised machine learning (Calibrated Linear SVM), deterministic AST/regex "
        "rules, unsupervised anomaly detection (Isolation Forest), and SHAP explainability "
        "to detect and prevent SQL injection attacks in real time."
    ),
    openapi_tags=openapi_tags,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

# Custom Middlewares (Order: RequestID/Timing -> RateLimiting -> CORS)
app.add_middleware(RequestIDAndTimingMiddleware)
app.add_middleware(MonitoringBodyLimitMiddleware)
app.add_middleware(
    RateLimitMiddleware,
    requests_per_minute=settings.RATE_LIMIT_REQUESTS_PER_MINUTE,
    enabled=settings.RATE_LIMIT_ENABLED,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Exception Handlers
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Handle Pydantic validation errors safely without exposing internals."""
    req_id = safe_request_id(getattr(request.state, "request_id", None))
    request.state.request_id = req_id
    err_details = [safe_error_detail(err) for err in exc.errors()]
    logger.warning("Request validation failed: %s", validation_diagnostics(request, req_id, err_details))
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "Validation Error",
            "request_id": req_id,
            "detail": err_details,
            "details": err_details,
        },
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Global fallback exception handler to prevent traceback and secret leakage."""
    req_id = safe_request_id(getattr(request.state, "request_id", None))
    request.state.request_id = req_id
    logger.error("Request failed: %s", request_diagnostics(request, req_id, validation=False))
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "Internal Server Error",
            "request_id": req_id,
            "message": "An unexpected error occurred while processing your request.",
        },
    )


@app.get(
    "/",
    status_code=status.HTTP_200_OK,
    tags=["Root"],
    summary="Platform Info",
)
def root_info() -> JSONResponse:
    """Root endpoint providing platform identity and API documentation links."""
    return JSONResponse(
        content={
            "platform": "SQLShield",
            "version": __version__,
            "status": "operational",
            "docs": "/docs",
            "redoc": "/redoc",
            "openapi": "/openapi.json",
            "api_v1": settings.API_V1_PREFIX,
            "health": f"{settings.API_V1_PREFIX}/health",
            "readiness": f"{settings.API_V1_PREFIX}/ready",
            "auth": f"{settings.API_V1_PREFIX}/auth",
            "users": f"{settings.API_V1_PREFIX}/users",
            "history": f"{settings.API_V1_PREFIX}/history",
            "audit_logs": f"{settings.API_V1_PREFIX}/audit-logs",
            "detect": f"{settings.API_V1_PREFIX}/detect",
            "explain": f"{settings.API_V1_PREFIX}/explain",
            "rules": f"{settings.API_V1_PREFIX}/rules",
            "models": f"{settings.API_V1_PREFIX}/models",
        }
    )


# Register API v1 Routers
app.include_router(api_v1_router, prefix=settings.API_V1_PREFIX)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.app.main:app",
        host=settings.BACKEND_HOST,
        port=settings.BACKEND_PORT,
        reload=settings.DEBUG,
    )
