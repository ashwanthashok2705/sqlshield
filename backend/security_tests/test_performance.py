"""Mock database benchmark and batch query-count regression."""

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from performance.benchmark import BenchmarkConfig, benchmark


def test_mock_audit_benchmark(security_modules):
    from backend.app.repositories.telemetry_repo import persist_gateway_events
    from sqlshield_gateway.telemetry import SecurityEvent

    event = SecurityEvent(source="gateway", kind="gateway_decision", outcome="DENY", execution="NOT_STARTED")
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [event.event_id]))),
        commit=AsyncMock(),
    )

    async def operation():
        await persist_gateway_events(session, [event])
        return "success"

    result = asyncio.run(benchmark("audit_mock", operation, BenchmarkConfig(samples=20)))
    assert all(r["success"] == 20 for r in result["runs"])
    if os.environ.get("SQLSHIELD_BENCHMARK_RECORD") == "after":
        path = Path("performance/results/audit_mock.json")
        if path.exists():
            raise ValueError("Refuse overwrite")
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")


def test_batch_no_refresh_selects(security_modules):
    from backend.app.repositories.history_repo import HistoryRepository

    session = SimpleNamespace(add_all=Mock(), commit=AsyncMock(), refresh=AsyncMock())
    record = dict(
        query_text="fixture",
        prediction="NORMAL",
        ml_confidence=0.9,
        rule_score=0,
        risk_score=0,
        decision="ALLOW",
        model_version="fixture",
        policy_version="fixture",
        latency_ms=0,
    )
    entries = asyncio.run(HistoryRepository.persist_batch(session, [record] * 10))
    assert len(entries) == 10 and len({e.id for e in entries}) == 10
    assert all(e.created_at is not None and e.raw_sample_redacted == "[REDACTED_BY_POLICY]" for e in entries)
    session.commit.assert_awaited_once()
    session.refresh.assert_not_called()
