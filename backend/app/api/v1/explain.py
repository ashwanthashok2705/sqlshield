"""SHAP Explainability API Endpoint."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.analysis import analysis_workload
from backend.app.core.rbac import Permission
from backend.app.core.request_logging import failure_diagnostics
from backend.app.db.session import get_async_db
from backend.app.dependencies.auth import get_current_user, http_bearer, require_permission
from backend.app.schemas.explain import (
    ExplainRequest,
    ExplainResponse,
)
from backend.app.services.detection_service import (
    DetectionService,
    get_detection_service,
)

logger = logging.getLogger("sqlshield.api.explain")
router = APIRouter()
_check_explanation_permission = require_permission(Permission.EXPLANATION_VIEW)


async def require_explanation_access(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(http_bearer)],
    db: Annotated[AsyncSession, Depends(get_async_db)],
) -> None:
    """Reuse authentication/RBAC, with this endpoint's inactive-user 401 contract."""
    try:
        user = await get_current_user(credentials, db)
    except HTTPException as exc:
        if exc.status_code == 403 and exc.detail == "User account is inactive":
            raise HTTPException(
                status_code=401, detail="Could not validate credentials", headers={"WWW-Authenticate": "Bearer"}
            ) from None
        raise
    await _check_explanation_permission(current_user=user)


@router.post(
    "/explain",
    response_model=ExplainResponse,
    dependencies=[Depends(require_explanation_access)],
    status_code=status.HTTP_200_OK,
    summary="Explain Query Attribution (SHAP)",
    description=(
        "Computes exact closed-form Shapley additive attributions for a given SQL query using "
        "the Phase 7 SHAP LinearExplainer. "
        "\n\n**Explicit Explanation Semantics:**"
        "\n1. SHAP explains the **uncalibrated ensemble linear decision margin** f_bar(x) = w_bar.T @ x + b_bar."
        "\n2. SHAP does NOT directly explain the calibrated probability produced by CalibratedClassifierCV.predict_proba()."
        "\n3. Positive attributions shift the decision margin towards the malicious class."
        "\n4. Negative attributions shift the decision margin towards the benign class."
        "\n5. SHAP values are additive units of the linear margin, not direct probability percentage points."
        "\n6. The calibrated champion model remains solely responsible for the actual prediction and probability."
    ),
    responses={
        200: {"description": "SHAP explanation successfully generated with exact additivity"},
        401: {"description": "Missing, invalid, expired or inactive credentials"},
        403: {"description": "Explanation permission required"},
        422: {"description": "Input validation error"},
        503: {"description": "SHAP explainability component is currently unavailable or degraded"},
    },
)
async def explain_query(
    request: ExplainRequest,
    service: DetectionService = Depends(get_detection_service),
) -> ExplainResponse:
    """Generate on-demand SHAP feature attributions and natural narrative for a SQL query."""
    if not service.shap_explainer or not getattr(service.shap_explainer, "is_available", False):
        logger.warning("Rejecting /explain request: SHAP explainer component is unavailable")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SHAP explanation component is currently unavailable or uninitialized.",
        )

    try:
        response = await analysis_workload.run(
            service.explain,
            query=request.query,
            top_k=request.top_k,
        )
        return response
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Explanation operation failed: %s", failure_diagnostics("explain"))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while computing SHAP feature attributions.",
        ) from exc
