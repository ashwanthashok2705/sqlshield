"""Bounded safe observability contracts. No application, DB, model or network imports."""

import math
import threading
import time
from collections import Counter, deque
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from itertools import islice
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Kind = Literal[
    "detection_received",
    "detection_completed",
    "detection_failed",
    "gateway_decision",
    "operation_completed",
    "operation_failed",
    "execution_unknown",
    "context_rejected",
    "authentication_failure",
    "authorization_failure",
    "validation_failure",
    "component_degraded",
    "audit_failure",
    "audit_intent",
    "api_request",
]
Component = Literal[
    "api",
    "supervised_ml",
    "rule_engine",
    "isolation_forest",
    "shap_explainer",
    "hybrid_engine",
    "database",
    "gateway",
    "audit",
    "metrics",
]
Health = Literal["available", "degraded", "unavailable", "unknown"]


class SecurityEvent(BaseModel):
    """Immutable wire envelope. IDs are server-generated, never request header values."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    correlation_id: UUID = Field(default_factory=uuid4)
    source: Literal["backend", "gateway"]
    kind: Kind
    decision: Literal["ALLOW", "MONITOR", "REVIEW", "BLOCK"] | None = None
    outcome: Literal["PERMIT", "DENY", "HOLD", "UNAVAILABLE"] | None = None
    execution: Literal["NOT_STARTED", "SUCCEEDED", "FAILED", "UNKNOWN"] | None = None
    detector_status: Health = "unknown"
    failure: Literal[
        "capacity",
        "none",
        "invalid_input",
        "authentication",
        "authorization",
        "http_error",
        "timeout",
        "transport",
        "invalid_response",
        "degraded",
        "lifecycle",
        "unexpected",
        "invalid_context",
        "operation",
        "audit",
    ] = "none"
    component: Component | None = None
    latency_ms: int | None = Field(default=None, ge=0, le=60000)
    gateway_overhead_ms: int | None = Field(default=None, ge=0, le=60000)
    prediction: Literal["NORMAL", "SQL_INJECTION"] | None = None

    @field_validator("event_id", "correlation_id", mode="before")
    @classmethod
    def wire_uuid(cls, value):
        if type(value) is str and len(value) == 36:
            parsed = UUID(value)
            if str(parsed) == value:
                return parsed
        return value

    @field_validator("timestamp", mode="before")
    @classmethod
    def wire_datetime(cls, value):
        if type(value) is str and len(value) <= 35:
            return datetime.fromisoformat(value)
        return value

    @field_validator("event_id", "correlation_id")
    @classmethod
    def random_identity(cls, value):
        if value.version != 4:
            raise ValueError("Random event identity required")
        return value

    @field_validator("timestamp")
    @classmethod
    def utc(cls, value):
        if value.tzinfo is None or value.utcoffset().total_seconds() != 0:
            raise ValueError("UTC timestamp required")
        return value

    @model_validator(mode="after")
    def semantics(self):
        gateway = {
            "gateway_decision",
            "operation_completed",
            "operation_failed",
            "execution_unknown",
            "context_rejected",
        }
        if (self.kind in gateway and self.source != "gateway") or (
            self.kind.startswith("detection_") and self.source != "backend"
        ):
            raise ValueError("Invalid event source")
        if self.source == "backend" and (self.outcome is not None or self.execution is not None):
            raise ValueError("Backend detection is not enforcement evidence")
        if self.kind == "detection_completed" and (self.decision is None or self.prediction is None):
            raise ValueError("Completed detection requires a decision and prediction")
        if self.kind in gateway:
            if self.outcome is None or self.execution is None:
                raise ValueError("Gateway evidence requires outcome and execution")
            if self.outcome == "PERMIT" and self.decision not in {"ALLOW", "MONITOR"}:
                raise ValueError("Invalid permit evidence")
            if self.kind == "gateway_decision" and self.execution != "NOT_STARTED":
                raise ValueError("Decision is not execution")
            expected = {
                "operation_completed": "SUCCEEDED",
                "operation_failed": "FAILED",
                "execution_unknown": "UNKNOWN",
            }.get(self.kind)
            if expected and self.execution != expected:
                raise ValueError("Invalid execution evidence")
            if self.kind == "operation_completed" and self.outcome != "PERMIT":
                raise ValueError("Completion requires permit evidence")
        if self.kind != "detection_completed" and self.prediction is not None:
            raise ValueError("Prediction belongs to completed detections")
        if (
            self.kind == "gateway_decision"
            and self.outcome == "PERMIT"
            and (self.failure != "none" or self.detector_status != "available")
        ):
            raise ValueError("Permit requires validated detector evidence")
        if self.kind == "audit_intent" and (
            self.source != "gateway"
            or self.outcome != "PERMIT"
            or self.execution != "NOT_STARTED"
            or self.decision not in {"ALLOW", "MONITOR"}
            or self.failure != "none"
            or self.detector_status != "available"
        ):
            raise ValueError("Invalid pre-execution intent")
        if self.gateway_overhead_ms is not None and self.kind != "gateway_decision":
            raise ValueError("Overhead belongs to gateway decisions")
        return self


def bounded_ms(seconds: float) -> int:
    return min(60000, max(0, int(seconds * 1000)))


def gateway_event(event) -> SecurityEvent:
    """Project only validated SDK fields; never inspect input, headers or exception text."""
    phase = event.phase
    kind = "gateway_decision"
    if phase == "context":
        kind = "context_rejected"
    elif phase == "operation":
        kind = {
            "SUCCEEDED": "operation_completed",
            "UNKNOWN": "execution_unknown",
            "FAILED": "operation_failed",
            "NOT_STARTED": "context_rejected",
        }[event.execution.value]
    elif phase == "audit":
        kind = "audit_failure"
    elif phase == "audit_intent":
        kind = "audit_intent"
    elif phase != "decision":
        raise ValueError("Invalid gateway event phase")
    return SecurityEvent(
        event_id=UUID(event.event_id),
        timestamp=event.timestamp,
        correlation_id=UUID(event.correlation_id),
        source="gateway",
        kind=kind,
        decision=event.decision.value if event.decision else None,
        outcome=event.outcome,
        execution=event.execution.value,
        detector_status={"healthy": "available", "degraded": "degraded", "failed": "unavailable"}[
            event.detector_status
        ],
        failure=event.failure.value,
        latency_ms=event.latency_ms,
        gateway_overhead_ms=event.gateway_overhead_ms,
        component="gateway",
    )


def quantiles(values: list[int]) -> dict:
    ordered = sorted(values)
    return {
        "count": len(values),
        **{f"p{p}_ms": ordered[max(0, math.ceil(len(values) * p / 100) - 1)] if values else None for p in (50, 95, 99)},
    }


class Collector:
    """Thread-safe retained-event windows, not lifetime counters or a durable audit log.

    Max 10,000 events / one hour. Receive monotonic time drives windows; sender clocks
    cannot backdate samples. Duplicate IDs suppressed only while retained. No labels
    derived from identifiers. Eviction and retention coverage are explicit.
    """

    def __init__(self, capacity: int = 10000, *, clock: Callable[[], float] = time.monotonic):
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("Invalid capacity")
        self.capacity = capacity
        self.clock = clock
        self.started = clock()
        self.instance_id = str(uuid4())
        self._events = deque()
        self._ids = set()
        self._lock = threading.RLock()
        self.evicted = 0
        self.last_eviction = None
        self.failures = 0

    def _prune(self, now):
        while self._events and self._events[0][0] <= now - 3600:
            _, old = self._events.popleft()
            self._ids.remove(old.event_id)

    def record(self, event: SecurityEvent) -> bool:
        # Revalidate even model_construct() and malicious subclasses at trust boundaries.
        if type(event) is not SecurityEvent:
            raise ValueError("Invalid event")
        event = SecurityEvent.model_validate(event.model_dump())
        with self._lock:
            now = self.clock()
            self._prune(now)
            if event.event_id in self._ids:
                return False
            if len(self._events) == self.capacity:
                _, old = self._events.popleft()
                self._ids.remove(old.event_id)
                self.evicted += 1
                self.last_eviction = now
            self._events.append((now, event))
            self._ids.add(event.event_id)
            return True

    def optional(self, event: SecurityEvent) -> bool:
        try:
            return self.record(event)
        except Exception:
            with self._lock:
                self.failures += 1
            return False

    def gateway_sink(self, event) -> None:
        try:
            self.record(gateway_event(event))
        except Exception:
            with self._lock:
                self.failures += 1

    def snapshot(self, window_seconds: int = 300, *, offset: int = 0, limit: int = 20) -> dict:
        if (
            type(window_seconds) is not int
            or not 1 <= window_seconds <= 3600
            or type(offset) is not int
            or not 0 <= offset <= 10000
            or type(limit) is not int
            or not 1 <= limit <= 100
        ):
            raise ValueError("Invalid monitoring window or pagination")
        with self._lock:
            now = self.clock()
            self._prune(now)
            events = [e for t, e in self._events if t > now - window_seconds]
            counts = Counter(e.kind for e in events)
            detections = [e for e in events if e.kind == "detection_completed"]
            gateway = [e for e in events if e.kind == "gateway_decision"]
            operations = [
                e for e in events if e.kind in {"operation_completed", "operation_failed", "execution_unknown"}
            ]
            decision_counts = Counter(e.decision for e in detections)
            distribution = {d: decision_counts[d] for d in ("ALLOW", "MONITOR", "REVIEW", "BLOCK")}
            failure_counts = Counter(e.failure for e in gateway)
            failures = {
                f: failure_counts[f]
                for f in (
                    "timeout",
                    "capacity",
                    "authentication",
                    "invalid_input",
                    "invalid_response",
                    "transport",
                    "http_error",
                    "degraded",
                    "audit",
                )
            }
            errors = sum(e.failure != "none" for e in gateway)
            return {
                "source": "process_retained_events",
                "instance_id": self.instance_id,
                "generated_at": datetime.now(UTC).isoformat(),
                "window_seconds": window_seconds,
                "coverage": {
                    "process_age_seconds": int(max(0, now - self.started)),
                    "capacity": self.capacity,
                    "evicted_total": self.evicted,
                    "window_truncated": self.last_eviction is not None and self.last_eviction > now - window_seconds,
                    "metrics_failures": self.failures,
                    "durable": False,
                    "gateway_delivery": "optional_operator_bridge",
                },
                "detection": {
                    "requests": counts["detection_received"],
                    "completed": len(detections),
                    "normal": sum(e.prediction == "NORMAL" for e in detections),
                    "sql_injection": sum(e.prediction == "SQL_INJECTION" for e in detections),
                    "failures": counts["detection_failed"],
                    "degraded": sum(e.detector_status == "degraded" for e in detections),
                    "error_rate": counts["detection_failed"] / (counts["detection_failed"] + len(detections))
                    if counts["detection_failed"] + len(detections)
                    else None,
                    "decisions": distribution,
                },
                "gateway": {
                    "protected_requests": len(gateway),
                    "permitted": sum(e.outcome == "PERMIT" for e in gateway),
                    "monitored": sum(e.outcome == "PERMIT" and e.decision == "MONITOR" for e in gateway),
                    "denied": sum(e.outcome != "PERMIT" for e in gateway),
                    "errors": errors,
                    "error_rate": errors / len(gateway) if gateway else None,
                    "failures": failures,
                    "execution_succeeded": counts["operation_completed"],
                    "execution_failed": counts["operation_failed"],
                    "execution_unknown": counts["execution_unknown"],
                    "context_rejected": counts["context_rejected"],
                },
                "security": {
                    "authentication_failures": counts["authentication_failure"],
                    "authorization_failures": counts["authorization_failure"],
                    "validation_failures": counts["validation_failure"],
                    "audit_failures": counts["audit_failure"],
                    "http_requests": counts["api_request"],
                },
                "latency": {
                    "detection": quantiles([e.latency_ms for e in detections if e.latency_ms is not None]),
                    "http_request": quantiles(
                        [e.latency_ms for e in events if e.kind == "api_request" and e.latency_ms is not None]
                    ),
                    "enforcement": quantiles([e.latency_ms for e in gateway if e.latency_ms is not None]),
                    "gateway_overhead": quantiles(
                        [e.gateway_overhead_ms for e in gateway if e.gateway_overhead_ms is not None]
                    ),
                    "operation": quantiles([e.latency_ms for e in operations if e.latency_ms is not None]),
                },
                "events_total": len(events),
                "offset": offset,
                "limit": limit,
                "events": [e.model_dump(mode="json") for e in islice(reversed(events), offset, offset + limit)],
            }


class EventQueue:
    """Optional bounded bridge; caller schedules flush and supplies approved transport.

    Drop newest on overflow, explicit counters, one bounded batch per flush, no retries.
    Delivery callback must return exactly True only after durable server acknowledgement.
    A failed acknowledgement retains the batch (at-least-once attempt, ID dedup required).
    Never use this best-effort queue as a mandatory audit callback.
    """

    def __init__(self, capacity=1000):
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("Invalid queue capacity")
        self.capacity = capacity
        self._queue = deque()
        self._lock = threading.Lock()
        self._flushing = False
        self.dropped = 0
        self.delivery_failures = 0

    def __call__(self, event):
        safe = gateway_event(event)
        with self._lock:
            if len(self._queue) >= self.capacity:
                self.dropped += 1
            else:
                self._queue.append(safe)

    async def flush(self, deliver: Callable[[list[SecurityEvent]], Awaitable[bool]]) -> int:
        import asyncio

        with self._lock:
            if self._flushing or not self._queue:
                return 0
            self._flushing = True
            batch = list(self._queue)[:50]
        try:
            async with asyncio.timeout(5):
                if await deliver(batch) is not True:
                    raise ValueError("Delivery not acknowledged")
            with self._lock:
                for _ in batch:
                    self._queue.popleft()
            return len(batch)
        except Exception:
            self.delivery_failures += 1
            return 0
        finally:
            with self._lock:
                self._flushing = False
