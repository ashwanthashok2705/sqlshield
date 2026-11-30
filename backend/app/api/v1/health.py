"""System Health and Readiness Check Endpoints."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Response, status

from backend.app import __version__
from backend.app.core.config import settings
from backend.app.db.session import check_database_connectivity
from backend.app.schemas.health import (
    ComponentReadinessStatus,
    ComponentStatus,
    HealthResponse,
    ReadinessResponse,
)
from backend.app.services.detection_service import (
    DetectionService,
    get_detection_service,
)

router = APIRouter()


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Liveness Health Check",
    description="Check whether the backend application process is alive and responding.",
)
async def get_liveness() -> HealthResponse:
    """Return lightweight system liveness confirmation.

    Database status is reported, but database unavailability does not fail the liveness check.
    """
    db_connected = await check_database_connectivity()

    return HealthResponse(
        status="healthy",
        version=__version__,
        environment=settings.ENVIRONMENT,
        database_connected=db_connected,
        timestamp=datetime.now(UTC),
        components={
            "api_server": ComponentStatus(status="healthy", details="FastAPI process operational"),
            "database": ComponentStatus(
                status="healthy" if db_connected else "degraded",
                details="PostgreSQL connection active" if db_connected else "Database offline or unreachable",
            ),
        },
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    status_code=status.HTTP_200_OK,
    summary="Readiness Probe",
    description="Check whether required detection engines and database connectivity are operational.",
)
async def get_readiness(
    response: Response,
    service: DetectionService = Depends(get_detection_service),
) -> ReadinessResponse:
    """Evaluate component initialization, model readiness, and database connectivity."""
    readiness = service.get_readiness()
    # Public readiness must not expose private initialization exception text.
    # Copy before projection so service-owned diagnostics/state are not mutated.
    readiness = readiness.model_copy(deep=True)
    for component in readiness.components.values():
        if component.status != "available":
            component.details = {
                "degraded": "Component is operating in degraded mode.",
                "unavailable": "Component is unavailable.",
            }.get(component.status, "Component status is unknown.")
    db_connected = await check_database_connectivity()

    if db_connected:
        readiness.components["postgresql"] = ComponentReadinessStatus(
            status="available",
            required=False,
            details="PostgreSQL connection operational",
        )
    else:
        readiness.components["postgresql"] = ComponentReadinessStatus(
            status="unavailable",
            required=False,
            details="PostgreSQL offline or unreachable; persistence running in degraded mode",
        )
        if readiness.status == "ready":
            readiness.status = "degraded"

    if not readiness.ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return readiness
