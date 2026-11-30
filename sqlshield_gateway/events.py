"""Small immutable allow-listed event interface; no input/headers/exception fields."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from sqlshield_gateway.schemas import DecisionEnum


class ExecutionStatus(StrEnum):
    NOT_STARTED = "NOT_STARTED"
    SUCCEEDED = "SUCCEEDED"
    UNKNOWN = "UNKNOWN"
    FAILED = "FAILED"


class FailureCategory(StrEnum):
    NONE = "none"
    INVALID_INPUT = "invalid_input"
    AUTHENTICATION = "authentication"
    HTTP_ERROR = "http_error"
    TIMEOUT = "timeout"
    TRANSPORT = "transport"
    INVALID_RESPONSE = "invalid_response"
    DEGRADED = "degraded"
    LIFECYCLE = "lifecycle"
    UNEXPECTED = "unexpected"
    INVALID_CONTEXT = "invalid_context"
    OPERATION = "operation"
    AUDIT = "audit"
    CAPACITY = "capacity"


@dataclass(frozen=True)
class EnforcementEvent:
    correlation_id: str
    timestamp: datetime
    decision: DecisionEnum | None
    outcome: str
    detector_status: str
    failure: FailureCategory
    execution: ExecutionStatus
    latency_ms: int
    event_id: str = field(default_factory=lambda: str(uuid4()))
    phase: str = "decision"
    gateway_overhead_ms: int | None = None

    def __post_init__(self):
        from sqlshield_gateway.telemetry import gateway_event

        gateway_event(self)

    def as_dict(self) -> dict[str, str | int | None]:
        return {
            "event_id": self.event_id,
            "phase": self.phase,
            "gateway_overhead_ms": self.gateway_overhead_ms,
            "correlation_id": self.correlation_id,
            "timestamp": self.timestamp.astimezone(UTC).isoformat(),
            "decision": self.decision.value if self.decision else None,
            "outcome": self.outcome,
            "detector_status": self.detector_status,
            "failure": self.failure.value,
            "execution": self.execution.value,
            "latency_ms": self.latency_ms,
        }


EventSink = Callable[[EnforcementEvent], None]
