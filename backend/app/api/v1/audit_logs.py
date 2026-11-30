"""Audit Log API Endpoints."""

import math
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import Permission
from backend.app.db.session import get_async_db
from backend.app.dependencies.auth import require_permission
from backend.app.models.user import AdminUser
from backend.app.repositories.audit_repo import AuditRepository
from backend.app.schemas.audit import AuditLogItem, AuditLogListResponse

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get("", response_model=AuditLogListResponse)
async def list_audit_logs(
    db: Annotated[AsyncSession, Depends(get_async_db)],
    _: Annotated[AdminUser, Depends(require_permission(Permission.AUDIT_VIEW))],
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Items per page"),
    action: str | None = Query(None, description="Filter by action code, e.g. LOGIN_SUCCESS, USER_CREATED"),
) -> AuditLogListResponse:
    """Retrieve paginated immutable audit logs (Admin and Security Analyst only)."""
    items, total = await AuditRepository.list_logs(
        db=db,
        page=page,
        size=size,
        action=action,
    )
    pages = math.ceil(total / size) if total > 0 else 1

    return AuditLogListResponse(
        items=[AuditLogItem.model_validate(item) for item in items],
        total=total,
        page=page,
        size=size,
        pages=pages,
    )
