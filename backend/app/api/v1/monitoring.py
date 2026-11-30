"""Operator monitoring; detection service credentials never grant access."""

import asyncio
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core import observability as obs
from backend.app.core.rbac import Permission
from backend.app.db.session import get_async_db
from backend.app.dependencies.auth import reject_service_auth, require_permission
from backend.app.repositories.telemetry_repo import persist_gateway_events
from backend.app.services.detection_service import DetectionService, get_detection_service
from sqlshield_gateway.alerts import AlertRule
from sqlshield_gateway.telemetry import SecurityEvent

router = APIRouter(prefix="/monitoring", dependencies=[Depends(reject_service_auth)])
READ = Depends(require_permission(Permission.AUDIT_VIEW))
WRITE = Depends(require_permission(Permission.SYSTEM_CONFIG))


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    events: list[SecurityEvent] = Field(min_length=1, max_length=50)

    @model_validator(mode="after")
    def gateway_only(self):
        allowed = {
            "gateway_decision",
            "operation_completed",
            "operation_failed",
            "execution_unknown",
            "context_rejected",
            "audit_failure",
            "audit_intent",
        }
        if any(e.source != "gateway" or e.kind not in allowed for e in self.events):
            raise ValueError("Only trusted gateway evidence accepted")
        # Convert before JSON-mode UUID/datetime parsing in FastAPI, keeping envelope strict.
        return self


class RuleBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    rules: list[AlertRule] = Field(min_length=1, max_length=8)


@router.get("/summary", dependencies=[READ])
def summary(
    response: Response,
    window_seconds: Annotated[int, Query(ge=1, le=3600)] = 300,
    offset: Annotated[int, Query(ge=0, le=10000)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    service: DetectionService = Depends(get_detection_service),
):
    response.headers["Cache-Control"] = "no-store"
    try:
        data = obs.collector.snapshot(window_seconds, offset=offset, limit=limit)
    except Exception:
        raise HTTPException(503, "Monitoring metrics unavailable") from None
    data["health"] = obs.component_health(service)
    try:
        data["alerts"] = obs.alerts.evaluate(obs.collector)
    except Exception:
        data["alerts"] = {"status": "unavailable", "items": []}
    data["status"] = (
        "partial"
        if data["alerts"]["status"] != "available"
        or data["coverage"]["metrics_failures"]
        or data["coverage"]["window_truncated"]
        else "available"
    )
    return data


@router.post("/gateway-events")
async def ingest(batch: EventBatch, response: Response, actor=WRITE, db: AsyncSession = Depends(get_async_db)):
    response.headers["Cache-Control"] = "no-store"
    # Ingestion is trusted operator activity, not a gateway authentication alternative.
    now = datetime.now(UTC)
    if any(abs((now - e.timestamp).total_seconds()) > 3600 for e in batch.events):
        raise HTTPException(422, "Gateway event timestamp outside ingestion window")
    try:
        async with asyncio.timeout(5):
            inserted = await persist_gateway_events(db, batch.events, actor_id=actor.id)
    except Exception:
        try:
            async with asyncio.timeout(2):
                await db.rollback()
        except Exception:
            pass  # Do not replace the safe failure with raw rollback diagnostics.
        obs.emit("audit_failure", component="audit", failure="audit")
        raise HTTPException(503, "Audit persistence unavailable; batch not acknowledged") from None
    for event in batch.events:
        if event.event_id in inserted:
            obs.collector.optional(event)
    return {"acknowledged": True, "persisted": len(inserted), "duplicates": len(batch.events) - len(inserted)}


@router.put("/alerts/rules", dependencies=[WRITE])
def configure_alerts(batch: RuleBatch, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        obs.alerts.configure(batch.rules)
    except ValueError:
        raise HTTPException(422, "Invalid alert configuration") from None
    return {"rules": [r.model_dump() for r in obs.alerts.rules], "persistence": "process_only"}
