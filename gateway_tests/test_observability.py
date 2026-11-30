"""Phase 14: bounded telemetry and audit failure cannot authorize execution."""

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from gateway_tests.conftest import PRIVATE, body_for, wire
from sqlshield_gateway import DetectionClient, Protection, ProtectionDenied
from sqlshield_gateway.alerts import AlertEngine, AlertRule
from sqlshield_gateway.events import EnforcementEvent, ExecutionStatus, FailureCategory
from sqlshield_gateway.schemas import DecisionEnum
from sqlshield_gateway.telemetry import Collector, EventQueue, SecurityEvent, gateway_event


def completed(decision="ALLOW", **kwargs):
    return SecurityEvent(source="backend", kind="detection_completed", decision=decision, prediction="NORMAL", **kwargs)


@pytest.mark.parametrize(
    "field,value",
    [
        ("sql", PRIVATE),
        ("headers", {"Authorization": PRIVATE}),
        ("latency_ms", True),
        ("latency_ms", -1),
        ("latency_ms", 60001),
        ("latency_ms", float("nan")),
        ("kind", PRIVATE),
        ("component", PRIVATE),
        ("decision", PRIVATE),
        ("failure", PRIVATE),
        ("event_id", PRIVATE),
        ("correlation_id", PRIVATE),
        ("source", PRIVATE),
        ("timestamp", datetime.now()),
        ("event_id", "00000000-0000-0000-0000-000000000000"),
        ("outcome", "PERMIT"),
        ("execution", "SUCCEEDED"),
        ("prediction", "bad"),
    ],
)
def test_event_rejects_unsafe_fields(field, value):
    with pytest.raises(ValidationError):
        SecurityEvent(**{"source": "backend", "kind": "detection_received", field: value})


def test_event_roundtrip_size_and_identity():
    a, b = completed(), completed()
    assert a.event_id != b.event_id and a.correlation_id != b.correlation_id
    assert len(a.model_dump_json()) < 1024
    assert SecurityEvent.model_validate_json(a.model_dump_json()) == a
    with pytest.raises(ValidationError):
        a.kind = "detection_failed"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"source": "gateway", "kind": "detection_received"},
        {"source": "backend", "kind": "gateway_decision"},
        {
            "source": "gateway",
            "kind": "gateway_decision",
            "outcome": "PERMIT",
            "decision": "BLOCK",
            "execution": "NOT_STARTED",
        },
        {"source": "gateway", "kind": "gateway_decision", "outcome": "DENY", "execution": "SUCCEEDED"},
        {"source": "gateway", "kind": "operation_completed", "outcome": "DENY", "execution": "SUCCEEDED"},
    ],
)
def test_semantic_forgery_rejected(kwargs):
    with pytest.raises(ValidationError):
        SecurityEvent(**kwargs)


def test_window_duplicate_eviction_percentiles():
    now = [0.0]
    c = Collector(3, clock=lambda: now[0])
    first = completed("BLOCK", latency_ms=10)
    assert c.record(first) and not c.record(first)
    c.record(completed("REVIEW", latency_ms=20))
    c.record(completed("MONITOR", latency_ms=30))
    d = c.snapshot()
    assert d["detection"]["completed"] == 3
    assert d["gateway"]["denied"] == 0  # Detector BLOCK is not enforcement.
    assert d["latency"]["detection"] == {"count": 3, "p50_ms": 20, "p95_ms": 30, "p99_ms": 30}
    c.record(completed())
    assert c.snapshot()["coverage"]["window_truncated"]
    assert c.snapshot(limit=1, offset=2)["events"][0]["decision"] == "REVIEW"
    now[0] = 3601
    assert c.snapshot()["events_total"] == 0
    assert c.snapshot()["latency"]["detection"]["p95_ms"] is None
    assert not c.snapshot()["coverage"]["window_truncated"]


@pytest.mark.parametrize(
    "params", [{"window_seconds": 0}, {"window_seconds": 3601}, {"limit": 101}, {"offset": -1}, {"offset": True}]
)
def test_snapshot_bounds(params):
    with pytest.raises(ValueError):
        Collector().snapshot(**params)


def test_revalidate_construct_and_optional_failure(monkeypatch):
    c = Collector()
    assert not c.optional(SecurityEvent.model_construct(source="backend", kind=PRIVATE))
    assert c.failures == 1
    monkeypatch.setattr(c, "record", lambda _: (_ for _ in ()).throw(RuntimeError(PRIVATE)))
    assert not c.optional(completed())
    assert c.failures == 2


def event(decision="ALLOW"):
    return EnforcementEvent(
        str(uuid4()),
        datetime.now(UTC),
        DecisionEnum(decision),
        "PERMIT" if decision in {"ALLOW", "MONITOR"} else "DENY",
        "healthy",
        FailureCategory.NONE,
        ExecutionStatus.NOT_STARTED,
        10,
    )


@pytest.mark.parametrize("decision", ["ALLOW", "MONITOR", "REVIEW", "BLOCK"])
def test_gateway_semantics_and_no_sensitive_input(settings, decision):
    async def run():
        c = Collector()
        calls = []
        async with DetectionClient(
            settings, transport=httpx.MockTransport(lambda r: wire(body_for(r, decision)))
        ) as client:
            guard = Protection(client, event_sink=c.gateway_sink)
            request = object()
            try:
                async with guard.authorize(request, PRIVATE) as ctx:
                    await ctx.execute(request, lambda text: calls.append(text))
            except ProtectionDenied:
                pass
        data = c.snapshot()
        assert PRIVATE not in str(data)
        assert data["gateway"]["protected_requests"] == 1
        assert data["detection"]["completed"] == 0
        assert data["gateway"]["execution_succeeded"] == int(decision in {"ALLOW", "MONITOR"})
        assert len(calls) == int(decision in {"ALLOW", "MONITOR"})
        assert data["gateway"]["monitored"] == int(decision == "MONITOR")

    asyncio.run(run())


@pytest.mark.parametrize("ack", [False, None, "true", "error", True])
@pytest.mark.parametrize("emit_events", [True, False])
def test_mandatory_audit_before_grant(settings, ack, emit_events):
    async def run():
        events, calls, audits = [], [], []

        async def audit(e):
            audits.append(e)
            assert calls == [] and gateway_event(e).kind == "audit_intent"
            if ack == "error":
                raise RuntimeError(PRIVATE)
            return ack

        config = settings.model_copy(update={"emit_events": emit_events})
        async with DetectionClient(config, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            guard = Protection(client, event_sink=events.append, required_audit=audit)
            request = object()
            if ack is True:
                async with guard.authorize(request, PRIVATE) as ctx:
                    await ctx.execute(request, lambda _: calls.append(1))
            else:
                with pytest.raises(ProtectionDenied):
                    async with guard.authorize(request, PRIVATE):
                        calls.append(1)
        assert len(calls) == int(ack is True)
        assert len(audits) == 1
        assert PRIVATE not in str(events)
        if emit_events and ack is not True:
            assert events[-1].outcome == "DENY" and events[-1].failure is FailureCategory.AUDIT

    asyncio.run(run())


def test_queue_failure_retry_dedup_and_bounds():
    async def run():
        queue, c = EventQueue(2), Collector()
        queue(event())
        queue(event())
        queue(event())
        assert queue.dropped == 1

        async def failure(batch):
            c.record(batch[0])  # Lost acknowledgement after partial reception.
            raise RuntimeError(PRIVATE)

        async def success(batch):
            for e in batch:
                c.record(e)
            return True

        assert await queue.flush(failure) == 0
        assert queue.delivery_failures == 1
        assert await queue.flush(success) == 2
        assert await queue.flush(success) == 0
        assert c.snapshot()["gateway"]["protected_requests"] == 2

    asyncio.run(run())


def test_alert_minimum_cooldown_resolution_notification_failure():
    now, sent = [0.0], []
    c = Collector(clock=lambda: now[0])
    engine = AlertEngine(
        [AlertRule(name="block_rate", threshold=0.5, minimum_samples=2, window_seconds=10, cooldown_seconds=3)],
        clock=lambda: now[0],
        notify=sent.append,
    )
    c.record(completed("BLOCK"))
    assert engine.evaluate(c)["items"][0]["status"] == "unknown"
    c.record(completed("BLOCK"))
    assert engine.evaluate(c)["items"][0]["status"] == "active"
    engine.evaluate(c)
    assert len(sent) == 1
    now[0] = 4
    engine.evaluate(c)
    assert len(sent) == 2
    now[0] = 15
    assert engine.evaluate(c)["items"][0]["status"] == "unknown"
    c.record(completed())
    c.record(completed())
    assert engine.evaluate(c)["items"][0]["status"] == "resolved"
    assert sent[-1]["status"] == "resolved"
    engine.notify = lambda _: (_ for _ in ()).throw(RuntimeError(PRIVATE))
    for _ in range(3):
        c.record(completed("BLOCK"))
    assert engine.evaluate(c)["notification_failures"] == 1


@pytest.mark.parametrize(
    "name",
    [
        "block_rate",
        "review_rate",
        "detector_unavailable",
        "degradation",
        "gateway_timeout_rate",
        "authentication_failures",
        "enforcement_error_rate",
        "audit_failures",
    ],
)
def test_all_alerts_insufficient_empty(name):
    engine = AlertEngine([AlertRule(name=name, threshold=0.1)])
    assert engine.evaluate(Collector())["items"][0]["status"] == "unknown"


@pytest.mark.parametrize(
    "update",
    [
        {"threshold": -1.0},
        {"threshold": float("nan")},
        {"minimum_samples": 0},
        {"window_seconds": 3601},
        {"name": PRIVATE},
        {"cooldown_seconds": -1},
        {"severity": PRIVATE},
    ],
)
def test_invalid_alert_configuration(update):
    with pytest.raises(ValidationError):
        AlertRule(**{"name": "block_rate", "threshold": 0.1, **update})


def test_sustained_degradation_and_dedup_config():
    now = [0.0]
    rule = AlertRule(name="degradation", threshold=0.1, minimum_samples=1, sustain_seconds=5)
    engine = AlertEngine([rule], clock=lambda: now[0])
    c = Collector(clock=lambda: now[0])
    c.record(completed(detector_status="degraded"))
    assert engine.evaluate(c)["items"][0]["status"] == "pending"
    now[0] = 6
    assert engine.evaluate(c)["items"][0]["status"] == "active"
    with pytest.raises(ValueError):
        engine.configure([rule, rule])


def test_offset_timezone_rejected():
    with pytest.raises(ValidationError):
        completed(timestamp=datetime.now(UTC).astimezone(__import__("datetime").timezone(timedelta(hours=1))))


@pytest.mark.parametrize("case", ["timeout", "transport", "authentication", "invalid_response", "degraded"])
def test_actual_gateway_failure_metrics(settings, case):
    async def run():
        c, executions = Collector(), []

        def respond(request):
            if case == "timeout":
                raise httpx.ReadTimeout(PRIVATE)
            if case == "transport":
                raise httpx.ConnectError(PRIVATE)
            if case == "authentication":
                return wire({}, status=401)
            if case == "invalid_response":
                return wire(b"{}")
            body = body_for(request)
            body["degraded_mode"] = True
            return wire(body)

        async with DetectionClient(settings, transport=httpx.MockTransport(respond)) as client:
            guard = Protection(client, event_sink=c.gateway_sink)
            with pytest.raises(ProtectionDenied):
                async with guard.authorize(object(), PRIVATE):
                    executions.append(1)
        data = c.snapshot()
        assert not executions and data["gateway"]["denied"] == 1
        assert data["gateway"]["failures"][case] == 1
        assert data["latency"]["gateway_overhead"]["count"] == 1
        assert PRIVATE not in str(data)

    asyncio.run(run())


@pytest.mark.parametrize("cancel", [False, True])
def test_audit_timeout_or_cancellation_never_grants(settings, monkeypatch, cancel):
    async def run():
        calls = []

        async def audit(e):
            if cancel:
                raise asyncio.CancelledError()
            raise TimeoutError(PRIVATE)

        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            protection = Protection(client, required_audit=audit)
            with pytest.raises(asyncio.CancelledError if cancel else ProtectionDenied):
                async with protection.authorize(object(), PRIVATE):
                    calls.append(1)
            assert not protection._grants and not calls

    asyncio.run(run())


@pytest.mark.parametrize(
    "name",
    [
        "block_rate",
        "review_rate",
        "detector_unavailable",
        "degradation",
        "gateway_timeout_rate",
        "authentication_failures",
        "enforcement_error_rate",
        "audit_failures",
    ],
)
def test_every_alert_triggers_from_matching_evidence(name):
    c = Collector()
    for kind in ("detection_received", "detection_failed", "api_request", "authentication_failure", "audit_failure"):
        c.record(SecurityEvent(source="backend", kind=kind))
    c.record(completed("BLOCK", detector_status="degraded"))
    c.record(completed("REVIEW"))
    c.record(
        SecurityEvent(
            source="gateway", kind="gateway_decision", outcome="UNAVAILABLE", execution="NOT_STARTED", failure="timeout"
        )
    )
    engine = AlertEngine([AlertRule(name=name, threshold=0.0, minimum_samples=1)])
    assert engine.evaluate(c)["items"][0]["status"] == "active"


def test_zero_cooldown_disables_repeated_notifications():
    sent = []
    c = Collector()
    c.record(completed("BLOCK"))
    engine = AlertEngine(
        [AlertRule(name="block_rate", threshold=0.0, minimum_samples=1, cooldown_seconds=0)], notify=sent.append
    )
    for _ in range(5):
        engine.evaluate(c)
    assert len(sent) == 1


def test_terminal_window_error_rate_never_exceeds_one():
    clock = [0.0]
    c = Collector(clock=lambda: clock[0])
    c.record(SecurityEvent(source="backend", kind="detection_received"))
    clock[0] = 10.0
    c.record(SecurityEvent(source="backend", kind="detection_failed"))
    data = c.snapshot(window_seconds=5)
    assert data["detection"]["requests"] == 0
    assert data["detection"]["error_rate"] == 1.0


def test_durable_intent_is_not_confirmed_enforcement():
    from dataclasses import replace

    c = Collector()
    c.gateway_sink(replace(event(), phase="audit_intent"))
    assert c.snapshot()["gateway"]["protected_requests"] == 0


def test_source_only_required_audit_must_be_async(settings):
    from sqlshield_gateway import GatewayConfigurationError

    with pytest.raises(GatewayConfigurationError):
        Protection(DetectionClient(settings), required_audit=lambda _: True)
