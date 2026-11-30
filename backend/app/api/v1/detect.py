"""SQL Injection Detection API Endpoints."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.app.core import observability as obs
from backend.app.core.analysis import analysis_workload
from backend.app.core.config import settings
from backend.app.core.rbac import Permission, has_permission
from backend.app.core.request_logging import failure_diagnostics
from backend.app.db.session import AsyncSessionLocal
from backend.app.dependencies.auth import get_optional_current_user
from backend.app.models.user import AdminUser
from backend.app.repositories.history_repo import HistoryRepository
from backend.app.schemas.detection import (
    BatchDetectionRequest,
    BatchDetectionResponse,
    DetectionRequest,
    DetectionResponse,
)
from backend.app.services.detection_service import (
    DetectionService,
    get_detection_service,
)

logger = logging.getLogger("sqlshield.api.detect")
router = APIRouter()


@router.post(
    "/detect",
    response_model=DetectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Detect SQL Injection (Single Query)",
    description=(
        "Analyzes an input SQL query or parameter string using the SQLShield hybrid engine. "
        "Synthesizes the Phase 4 calibrated Supervised Linear SVM model with the Phase 5 "
        "deterministic Rule Engine to yield an authoritative Phase 6 risk score, risk level, "
        "and policy decision (ALLOW, MONITOR, REVIEW, BLOCK), with Isolation Forest anomaly "
        "detection in passive observation mode."
    ),
    responses={
        200: {"description": "Detection analysis successfully executed"},
        401: {"description": "Missing, invalid or conflicting credentials"},
        403: {"description": "Authenticated user lacks detection:submit"},
        422: {"description": "Input validation error (empty string, query length exceeded)"},
        503: {"description": "Detection engine components unavailable or uninitialized"},
    },
)
async def detect_single(
    request: DetectionRequest,
    req: Request,
    current_user: Annotated[AdminUser | None, Depends(get_optional_current_user)] = None,
    service: DetectionService = Depends(get_detection_service),
) -> DetectionResponse:
    """Analyze a single SQL query string for injection vulnerabilities."""
    # Enforce RBAC for authenticated callers (RBAC-P9-001):
    # The dependency permits services and explicitly enabled local anonymous calls.
    # Authenticated callers must possess the 'detection:submit' permission (viewers are restricted).
    if current_user is not None and not has_permission(current_user.role, Permission.DETECTION_SUBMIT):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operation not permitted. Required permission: detection:submit",
        )

    obs.service_correlation(req, request.request_id)
    obs.detection_started(req)
    if not service.is_ready:
        obs.detection_failed(req)
        logger.error("Rejecting /detect request: detection service is not ready")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Detection engine components are not operational or currently uninitialized.",
        )

    # Use middleware-generated request ID if client did not supply one
    request_id = request.request_id or getattr(req.state, "request_id", None)

    try:
        # Offload synchronous ML and pattern matching to threadpool
        target_dbms = request.dbms or request.dbms_context
        response = await analysis_workload.run(
            service.detect,
            query=request.query,
            dbms_context=target_dbms,
            request_id=request_id,
        )
    except HTTPException:
        obs.detection_failed(req)
        raise
    except Exception as exc:
        obs.detection_failed(req)
        logger.error(
            "Detection operation failed: %s", failure_diagnostics("detect_single", request=req, correlation=request_id)
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred during detection analysis.",
        ) from exc

    obs.detection_completed(req, response)
    # Persist detection result to PostgreSQL (resilient to database failure)
    try:
        async with AsyncSessionLocal() as session:
            prediction_label = "SQL_INJECTION" if response.ml_result.predicted_class == 1 else "NORMAL"
            matched_rules_data = {
                "rule_ids": [m.rule_id for m in response.rule_result.matches],
                "match_count": response.rule_result.match_count,
                "highest_severity": response.rule_result.highest_severity,
            }
            client_ip = req.client.host if req.client else None
            anomaly_score = response.anomaly_result.anomaly_score if response.anomaly_result else None
            rule_score_val = 100.0 if response.rule_result.is_malicious else 0.0

            await HistoryRepository.persist_detection(
                db=session,
                query_text=request.query,
                prediction=prediction_label,
                ml_confidence=response.ml_result.confidence,
                rule_score=rule_score_val,
                risk_score=response.hybrid_risk_score,
                decision=response.decision.value if hasattr(response.decision, "value") else str(response.decision),
                model_version=response.ml_result.model_version,
                policy_version=settings.POLICY_VERSION,
                latency_ms=response.total_latency_ms,
                request_id=request_id,
                user_id=current_user.id if current_user else None,
                anomaly_score=anomaly_score,
                matched_rules=matched_rules_data,
                explanation_summary=response.evidence.model_dump() if response.evidence else None,
                client_ip=client_ip,
                input_type="service_http_parameter" if req.state.detection_origin == "service" else "http_parameter",
            )
    except Exception:
        obs.emit("audit_failure", request=req, component="database", failure="audit")
        logger.warning(
            "Detection persistence failed: %s",
            failure_diagnostics("persist_single", request=req, correlation=request_id),
        )

    return response


@router.post(
    "/detect/batch",
    response_model=BatchDetectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Detect SQL Injection (Batch)",
    description=(
        "Performs vectorized batch SQL injection detection across up to 100 queries. "
        "Preserves strict input order in the response and safely encapsulates individual "
        "item failures without failing the batch."
    ),
    responses={
        200: {"description": "Batch detection executed successfully"},
        401: {"description": "Missing, invalid or conflicting credentials"},
        403: {"description": "Authenticated user lacks detection:submit"},
        422: {"description": "Batch size validation error (empty or exceeds 100 items)"},
        503: {"description": "Detection engine components unavailable"},
    },
)
async def detect_batch(
    request: BatchDetectionRequest,
    req: Request,
    current_user: Annotated[AdminUser | None, Depends(get_optional_current_user)] = None,
    service: DetectionService = Depends(get_detection_service),
) -> BatchDetectionResponse:
    """Analyze a batch of SQL query strings for injection vulnerabilities."""
    # Enforce RBAC for authenticated callers (RBAC-P9-001)
    if current_user is not None and not has_permission(current_user.role, Permission.DETECTION_SUBMIT):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operation not permitted. Required permission: detection:submit",
        )

    obs.service_correlation(req, request.batch_id)
    obs.detection_started(req, len(request.queries))
    if not service.is_ready:
        obs.detection_failed(req, len(request.queries))
        logger.error("Rejecting /detect/batch request: detection service is not ready")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Detection engine components are not operational or currently uninitialized.",
        )

    batch_id = request.batch_id or getattr(req.state, "request_id", None)

    try:
        response = await analysis_workload.run(
            service.detect_batch,
            queries=request.queries,
            dbms_context=request.dbms or request.dbms_context,
            batch_id=batch_id,
        )
    except HTTPException:
        obs.detection_failed(req, len(request.queries))
        raise
    except Exception as exc:
        obs.detection_failed(req, len(request.queries))
        logger.error(
            "Detection operation failed: %s", failure_diagnostics("detect_batch", request=req, correlation=batch_id)
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred during batch detection analysis.",
        ) from exc

    for item in response.results:
        if item.status == "success" and item.detection:
            obs.detection_completed(req, item.detection)
        else:
            obs.detection_failed(req)
    # Persist batch detection results to PostgreSQL in a single transaction
    try:
        async with AsyncSessionLocal() as session:
            client_ip = req.client.host if req.client else None
            records_to_persist = []
            for item in response.results:
                if item.status == "success" and item.detection:
                    d = item.detection
                    q_text = str(request.queries[item.index])
                    rule_score_val = 100.0 if d.rule_result.is_malicious else 0.0
                    records_to_persist.append(
                        {
                            "query_text": q_text,
                            "request_id": d.request_id,
                            "user_id": current_user.id if current_user else None,
                            "client_ip": client_ip,
                            "prediction": "SQL_INJECTION" if d.ml_result.predicted_class == 1 else "NORMAL",
                            "ml_confidence": d.ml_result.confidence,
                            "rule_score": rule_score_val,
                            "anomaly_score": d.anomaly_result.anomaly_score if d.anomaly_result else None,
                            "risk_score": d.hybrid_risk_score,
                            "decision": d.decision.value if hasattr(d.decision, "value") else str(d.decision),
                            "matched_rules": {
                                "rule_ids": [m.rule_id for m in d.rule_result.matches],
                                "match_count": d.rule_result.match_count,
                                "highest_severity": d.rule_result.highest_severity,
                            },
                            "explanation_summary": d.evidence.model_dump() if d.evidence else None,
                            "model_version": d.ml_result.model_version,
                            "policy_version": settings.POLICY_VERSION,
                            "latency_ms": d.total_latency_ms,
                            "input_type": "service_http_parameter"
                            if req.state.detection_origin == "service"
                            else "http_parameter",
                        }
                    )

            if records_to_persist:
                await HistoryRepository.persist_batch(session, records_to_persist)
    except Exception:
        obs.emit("audit_failure", request=req, component="database", failure="audit")
        logger.warning(
            "Detection persistence failed: %s",
            failure_diagnostics("persist_batch", request=req, correlation=batch_id),
        )

    return response
