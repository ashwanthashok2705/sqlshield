"""Parameterized, idempotent reuse of existing audit_logs. No schema changes."""

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from backend.app.models.audit import AuditLog
from sqlshield_gateway.telemetry import SecurityEvent


async def persist_gateway_events(db, events: list[SecurityEvent], *, actor_id=None):
    if not 1 <= len(events) <= 50:
        raise ValueError("Invalid audit batch")
    safe = [SecurityEvent.model_validate(e.model_dump()) for e in events]
    if any(e.source != "gateway" for e in safe):
        raise ValueError("Invalid audit source")
    # Identical IDs are first-write-wins. Never overwrite prior audit evidence.
    unique = {e.event_id: e for e in safe}
    if any(unique[e.event_id] != e for e in safe):
        raise ValueError("Conflicting event identities")
    rows = [
        {
            "id": e.event_id,
            "action": "GATEWAY_" + e.kind.upper(),
            "entity_type": "GATEWAY",
            "entity_id": str(e.correlation_id),
            "timestamp": e.timestamp,
            "details": e.model_dump(mode="json"),
            "actor_id": actor_id,
            "ip_address": None,
        }
        for e in unique.values()
    ]
    result = await db.execute(
        insert(AuditLog).values(rows).on_conflict_do_nothing(index_elements=[AuditLog.id]).returning(AuditLog.id)
    )
    inserted = set(result.scalars().all())
    existing_ids = set(unique) - inserted
    if existing_ids:
        existing = await db.execute(select(AuditLog.id, AuditLog.details).where(AuditLog.id.in_(existing_ids)))
        stored = dict(existing.all())
        if any(stored.get(identity) != unique[identity].model_dump(mode="json") for identity in existing_ids):
            raise ValueError("Conflicting persisted event identity")
    await db.commit()
    return inserted
