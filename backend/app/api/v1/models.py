"""Model Information API Endpoint."""

from fastapi import APIRouter, Depends, status

from backend.app.schemas.models import ModelInfoResponse
from backend.app.services.detection_service import (
    DetectionService,
    get_detection_service,
)

router = APIRouter()


@router.get(
    "/models",
    response_model=ModelInfoResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Model & Engine Metadata",
    description=(
        "Retrieves non-sensitive architecture, configuration, operating threshold, "
        "and validation benchmark metadata for all integrated detection subsystems "
        "(Supervised ML Champion Model, Deterministic Rule Engine, Isolation Forest "
        "Anomaly Detector, and SHAP Explainability Engine)."
    ),
    responses={
        200: {"description": "Platform model metadata successfully retrieved"}
    },
)
def get_models_metadata(
    service: DetectionService = Depends(get_detection_service),
) -> ModelInfoResponse:
    """Return platform detection model and engine metadata catalog."""
    return service.get_models()
