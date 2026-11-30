"""Rule Catalog Information API Endpoint."""

from fastapi import APIRouter, Depends, status

from backend.app.schemas.rules import RuleCatalogResponse
from backend.app.services.detection_service import (
    DetectionService,
    get_detection_service,
)

router = APIRouter()


@router.get(
    "/rules",
    response_model=RuleCatalogResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Detection Rule Catalog",
    description=(
        "Retrieves public, non-sensitive metadata for all 15 deterministic SQL injection "
        "detection rules implemented in Phase 5. Includes rule ID, name, category, severity, "
        "engineering confidence, target DBMS scope, and high-level description."
    ),
    responses={
        200: {"description": "Full rule catalog metadata successfully retrieved"}
    },
)
def get_rule_catalog(
    service: DetectionService = Depends(get_detection_service),
) -> RuleCatalogResponse:
    """Return catalog of active deterministic detection rules."""
    return service.get_rules()
