"""Audit Log Pydantic Schemas."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AuditLogItem(BaseModel):
    """Audit log entry representation."""

    id: uuid.UUID
    actor_id: uuid.UUID | None = None
    action: str
    entity_type: str
    entity_id: str
    details: dict[str, Any] | None = None
    ip_address: str | None = None
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditLogListResponse(BaseModel):
    """Paginated collection of audit log entries."""

    items: list[AuditLogItem]
    total: int
    page: int
    size: int
    pages: int
