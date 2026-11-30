"""Audit Log Database Repository."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.audit import AuditLog


class AuditRepository:
    """Async repository for immutable audit log recording and querying."""

    @staticmethod
    async def record_event(
        db: AsyncSession,
        action: str,
        entity_type: str,
        entity_id: str,
        actor_id: uuid.UUID | None = None,
        details: dict[str, Any] | None = None,
        ip_address: str | None = None,
        *,
        commit: bool = True,
    ) -> AuditLog:
        """Create an immutable security audit event.

        Ensures sensitive attributes (passwords, tokens) are never included.
        """
        # Sanitize details to guarantee no credentials leak into audit records
        safe_details = {}
        if details:
            for k, v in details.items():
                if any(secret_kw in k.lower() for secret_kw in ("password", "token", "secret", "key")):
                    continue
                safe_details[k] = v

        audit_entry = AuditLog(
            id=uuid.uuid4(),
            actor_id=actor_id,
            action=action.upper(),
            entity_type=entity_type.upper(),
            entity_id=str(entity_id),
            details=safe_details if safe_details else None,
            ip_address=ip_address,
            timestamp=datetime.now(UTC),
        )
        db.add(audit_entry)
        if commit:
            await db.commit()
            await db.refresh(audit_entry)
        else:
            await db.flush()
        return audit_entry

    @staticmethod
    async def list_logs(
        db: AsyncSession,
        page: int = 1,
        size: int = 20,
        action: str | None = None,
    ) -> tuple[list[AuditLog], int]:
        """Fetch a paginated list of audit events."""
        conditions = []
        if action:
            conditions.append(AuditLog.action == action.upper())

        count_stmt = select(func.count(AuditLog.id))
        if conditions:
            count_stmt = count_stmt.where(*conditions)
        total = (await db.execute(count_stmt)).scalar_one()

        offset = (page - 1) * size
        stmt = select(AuditLog).order_by(AuditLog.timestamp.desc()).offset(offset).limit(size)
        if conditions:
            stmt = stmt.where(*conditions)

        result = await db.execute(stmt)
        items = list(result.scalars().all())
        return items, total
