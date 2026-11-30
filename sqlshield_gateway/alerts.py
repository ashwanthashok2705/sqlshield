"""Finite operational alert state; evaluation is independent of external notification."""

import threading
import time
from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sqlshield_gateway.telemetry import Collector

RuleName = Literal[
    "block_rate",
    "review_rate",
    "detector_unavailable",
    "degradation",
    "gateway_timeout_rate",
    "authentication_failures",
    "enforcement_error_rate",
    "audit_failures",
]


class AlertRule(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)
    name: RuleName
    threshold: float = Field(ge=0, le=1, allow_inf_nan=False)
    window_seconds: int = Field(default=300, ge=1, le=3600)
    minimum_samples: int = Field(default=20, ge=1, le=10000)
    severity: Literal["warning", "critical"] = "warning"
    cooldown_seconds: int = Field(default=60, ge=0, le=3600)
    sustain_seconds: int = Field(default=0, ge=0, le=3600)


def default_rules():
    return [
        AlertRule(name=name, threshold=threshold, minimum_samples=minimum, severity=severity)
        for name, threshold, minimum, severity in [
            ("block_rate", 0.3, 20, "warning"),
            ("review_rate", 0.3, 20, "warning"),
            ("detector_unavailable", 0.0, 1, "critical"),
            ("degradation", 0.0, 5, "warning"),
            ("gateway_timeout_rate", 0.1, 20, "critical"),
            ("authentication_failures", 0.0, 10, "warning"),
            ("enforcement_error_rate", 0.1, 20, "critical"),
            ("audit_failures", 0.0, 1, "critical"),
        ]
    ]


class AlertEngine:
    """One state per allowlisted rule, no event-derived alert keys or labels.

    Strict '>' threshold. Insufficient data/coverage loss is unknown, never resolved.
    Cooldown limits repeated active notifications; resolution always emits once.
    Sustained evaluation requires observations no more than one window apart.
    Notification callbacks are synchronous local sinks; external dispatch is separate.
    """

    def __init__(self, rules=None, *, clock=time.monotonic, notify: Callable[[dict], None] | None = None):
        self.clock = clock
        self.notify = notify
        self._lock = threading.RLock()
        self.states = {}
        self.notification_failures = 0
        self.configure(default_rules() if rules is None else rules)

    def configure(self, rules):
        if (
            not isinstance(rules, list)
            or not 1 <= len(rules) <= 8
            or any(type(r) is not AlertRule for r in rules)
            or len({r.name for r in rules}) != len(rules)
        ):
            raise ValueError("Invalid alert configuration")
        checked = [AlertRule.model_validate(r.model_dump()) for r in rules]
        with self._lock:
            self.rules = checked
            self.states.clear()

    @staticmethod
    def measure(name, data):
        d, g, s = data["detection"], data["gateway"], data["security"]
        return {
            "block_rate": (d["decisions"]["BLOCK"], d["completed"]),
            "review_rate": (d["decisions"]["REVIEW"], d["completed"]),
            "detector_unavailable": (d["failures"], d["failures"] + d["completed"]),
            "degradation": (d["degraded"], d["completed"]),
            "gateway_timeout_rate": (g["failures"]["timeout"], g["protected_requests"]),
            "authentication_failures": (s["authentication_failures"], s["http_requests"]),
            "enforcement_error_rate": (
                g["errors"] + g["execution_failed"] + g["execution_unknown"],
                g["protected_requests"] + g["execution_succeeded"] + g["execution_failed"] + g["execution_unknown"],
            ),
            "audit_failures": (s["audit_failures"], s["audit_failures"]),
        }[name]

    def evaluate(self, collector: Collector):
        with self._lock:
            now = self.clock()
            output = []
            snapshots = {}
            for rule in self.rules:
                if rule.window_seconds not in snapshots:
                    snapshots[rule.window_seconds] = collector.snapshot(rule.window_seconds, limit=1)
                data = snapshots[rule.window_seconds]
                numerator, count = self.measure(rule.name, data)
                state = self.states.setdefault(
                    rule.name, {"active": False, "last_sent": None, "since": None, "evaluated": now}
                )
                rate = numerator / count if count and 0 <= numerator <= count else None
                enough = (
                    rate is not None
                    and count >= rule.minimum_samples
                    and not data["coverage"]["window_truncated"]
                    and data["coverage"]["metrics_failures"] == 0
                )
                status = "unknown"
                if enough:
                    exceeds = rate > rule.threshold
                    if not exceeds:
                        state["since"] = None
                    elif state["since"] is None or now - state["evaluated"] > rule.window_seconds:
                        state["since"] = now
                    active = exceeds and now - state["since"] >= rule.sustain_seconds
                    status = "active" if active else ("pending" if exceeds else "resolved")
                    changed = active != state["active"]
                    state["active"] = active
                    if changed or (
                        active
                        and rule.cooldown_seconds > 0
                        and state["last_sent"] is not None
                        and now - state["last_sent"] >= rule.cooldown_seconds
                    ):
                        notification = {"name": rule.name, "status": status, "severity": rule.severity}
                        # Mark attempted before callback; a broken sink cannot create a storm.
                        state["last_sent"] = now
                        if self.notify:
                            try:
                                self.notify(notification)
                            except Exception:
                                self.notification_failures += 1
                else:
                    state["since"] = None
                state["evaluated"] = now
                output.append(
                    {
                        "name": rule.name,
                        "status": status,
                        "previously_active": state["active"],
                        "severity": rule.severity,
                        "rate": rate,
                        "samples": count,
                        "rule": rule.model_dump(),
                    }
                )
            return {
                "status": "available",
                "evaluation": "on_read",
                "notification_failures": self.notification_failures,
                "items": output,
            }
