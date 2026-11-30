"""Detection History API Endpoints."""

import math
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import Permission, has_permission
from backend.app.db.session import get_async_db
from backend.app.dependencies.auth import get_current_user, require_permission
from backend.app.models.user import AdminUser
from backend.app.repositories.audit_repo import AuditRepository
from backend.app.repositories.history_repo import HistoryRepository
from backend.app.schemas.history import (
    DetectionHistoryDetail,
    DetectionHistoryItem,
    DetectionHistoryListResponse,
)

router = APIRouter(prefix="/history", tags=["Detection History"])


@router.get("", response_model=DetectionHistoryListResponse)
async def list_detection_history(
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(get_current_user)],
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Items per page"),
    decision: str | None = Query(None, description="Filter by decision: ALLOW, MONITOR, REVIEW, BLOCK"),
) -> DetectionHistoryListResponse:
    """Retrieve paginated detection history.

    Users with DETECTION_VIEW_ALL view all logs.
    Users with only DETECTION_VIEW_OWN view only their own submissions.
    """
    can_view_all = has_permission(current_user.role, Permission.DETECTION_VIEW_ALL)
    can_view_own = has_permission(current_user.role, Permission.DETECTION_VIEW_OWN)

    if not can_view_all and not can_view_own:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view detection history",
        )

    user_id_filter = None if can_view_all else current_user.id

    items, total = await HistoryRepository.list_history(
        db=db,
        page=page,
        size=size,
        user_id=user_id_filter,
        decision=decision,
    )
    pages = math.ceil(total / size) if total > 0 else 1

    return DetectionHistoryListResponse(
        items=[DetectionHistoryItem.model_validate(item) for item in items],
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@router.get("/{detection_id}", response_model=DetectionHistoryDetail)
async def get_detection_record(
    detection_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(get_current_user)],
) -> DetectionHistoryDetail:
    """Retrieve detailed detection log by UUID."""
    record = await HistoryRepository.get_by_id(db, detection_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Detection record not found",
        )

    can_view_all = has_permission(current_user.role, Permission.DETECTION_VIEW_ALL)
    if not can_view_all and record.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to view this detection record",
        )

    return DetectionHistoryDetail.model_validate(record)


@router.delete("/{detection_id}", status_code=status.HTTP_200_OK)
async def delete_detection_record(
    detection_id: uuid.UUID,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(require_permission(Permission.DETECTION_DELETE))],
) -> dict[str, str]:
    """Delete a detection record (Admin only)."""
    client_ip = request.client.host if request.client else None

    deleted = await HistoryRepository.delete_by_id(db, detection_id, commit=False)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Detection record not found",
        )

    await AuditRepository.record_event(
        db=db,
        action="DETECTION_DELETED",
        entity_type="DETECTION",
        entity_id=str(detection_id),
        actor_id=current_user.id,
        details={"detection_id": str(detection_id)},
        ip_address=client_ip,
        commit=False,
    )
    await db.commit()

    return {"detail": f"Detection record '{detection_id}' successfully deleted"}
