"""Detection History Database Repository."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.config import settings
from backend.app.core.security import hash_ip, hash_query
from backend.app.models.detection import DetectionLog


def stored_explanation(summary: dict[str, Any] | None) -> dict[str, Any] | None:
    """Raw evidence is payload storage too; respect the same explicit opt-in."""
    if summary is None or settings.STORE_RAW_PAYLOADS:
        return summary
    return {key: value for key, value in summary.items() if key not in {"evidence_snippets", "matched_spans"}}


class HistoryRepository:
    """Async repository for DetectionLog persistence and querying."""

    @staticmethod
    async def persist_detection(
        db: AsyncSession,
        query_text: str,
        prediction: str,
        ml_confidence: float,
        rule_score: float,
        risk_score: float,
        decision: str,
        model_version: str,
        policy_version: str,
        latency_ms: float,
        request_id: str | None = None,
        user_id: uuid.UUID | None = None,
        anomaly_score: float | None = None,
        matched_rules: dict[str, Any] | None = None,
        explanation_summary: dict[str, Any] | None = None,
        client_ip: str | None = None,
        input_type: str = "http_parameter",
    ) -> DetectionLog:
        """Persist a single detection result with strict privacy adherence."""
        input_hash = hash_query(query_text)
        client_ip_hash = hash_ip(client_ip)

        # Enforce raw query privacy policy
        if settings.STORE_RAW_PAYLOADS:
            raw_sample = query_text[:2000]
        else:
            raw_sample = "[REDACTED_BY_POLICY]"

        log_entry = DetectionLog(
            id=uuid.uuid4(),
            request_id=request_id,
            user_id=user_id,
            input_hash=input_hash,
            input_type=input_type,
            input_length=len(query_text),
            raw_sample_redacted=raw_sample,
            prediction=prediction,
            ml_confidence=float(ml_confidence),
            rule_score=float(rule_score),
            anomaly_score=float(anomaly_score) if anomaly_score is not None else None,
            risk_score=float(risk_score),
            decision=decision,
            matched_rules=matched_rules,
            explanation_summary=stored_explanation(explanation_summary),
            model_version=model_version,
            policy_version=policy_version,
            client_ip_hash=client_ip_hash,
            latency_ms=float(latency_ms),
            created_at=datetime.now(UTC),
        )
        db.add(log_entry)
        await db.commit()
        await db.refresh(log_entry)
        return log_entry

    @staticmethod
    async def persist_batch(
        db: AsyncSession,
        records: list[dict[str, Any]],
    ) -> list[DetectionLog]:
        """Persist a batch of detection results in a single transaction."""
        entries: list[DetectionLog] = []
        for r in records:
            query_text = r["query_text"]
            input_hash = hash_query(query_text)
            client_ip_hash = hash_ip(r.get("client_ip"))

            if settings.STORE_RAW_PAYLOADS:
                raw_sample = query_text[:2000]
            else:
                raw_sample = "[REDACTED_BY_POLICY]"

            log_entry = DetectionLog(
                id=uuid.uuid4(),
                request_id=r.get("request_id"),
                user_id=r.get("user_id"),
                input_hash=input_hash,
                input_type=r.get("input_type", "http_parameter"),
                input_length=len(query_text),
                raw_sample_redacted=raw_sample,
                prediction=r["prediction"],
                ml_confidence=float(r["ml_confidence"]),
                rule_score=float(r["rule_score"]),
                anomaly_score=float(r["anomaly_score"]) if r.get("anomaly_score") is not None else None,
                risk_score=float(r["risk_score"]),
                decision=r["decision"],
                matched_rules=r.get("matched_rules"),
                explanation_summary=stored_explanation(r.get("explanation_summary")),
                model_version=r["model_version"],
                policy_version=r["policy_version"],
                client_ip_hash=client_ip_hash,
                latency_ms=float(r["latency_ms"]),
                created_at=datetime.now(UTC),
            )
            entries.append(log_entry)

        db.add_all(entries)
        await db.commit()
        # All returned fields are assigned above; expire_on_commit=False avoids
        # one SELECT per entry. No server-generated fields are consumed here.
        return entries

    @staticmethod
    async def get_by_id(
        db: AsyncSession,
        detection_id: uuid.UUID,
    ) -> DetectionLog | None:
        """Fetch detection record by UUID."""
        stmt = select(DetectionLog).where(DetectionLog.id == detection_id)
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def list_history(
        db: AsyncSession,
        page: int = 1,
        size: int = 20,
        user_id: uuid.UUID | None = None,
        decision: str | None = None,
    ) -> tuple[list[DetectionLog], int]:
        """Fetch a paginated list of detection records."""
        conditions = []
        if user_id is not None:
            conditions.append(DetectionLog.user_id == user_id)
        if decision is not None:
            conditions.append(DetectionLog.decision == decision.upper())

        count_stmt = select(func.count(DetectionLog.id))
        if conditions:
            count_stmt = count_stmt.where(*conditions)
        total = (await db.execute(count_stmt)).scalar_one()

        offset = (page - 1) * size
        stmt = select(DetectionLog).order_by(DetectionLog.created_at.desc()).offset(offset).limit(size)
        if conditions:
            stmt = stmt.where(*conditions)

        result = await db.execute(stmt)
        items = list(result.scalars().all())
        return items, total

    @staticmethod
    async def delete_by_id(
        db: AsyncSession,
        detection_id: uuid.UUID,
        *,
        commit: bool = True,
    ) -> bool:
        """Delete a detection record by UUID."""
        stmt = delete(DetectionLog).where(DetectionLog.id == detection_id)
        result = await db.execute(stmt)
        if commit:
            await db.commit()
        return result.rowcount > 0
