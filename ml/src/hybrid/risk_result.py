"""Result and contract definitions for the SQLShield Hybrid Detection Engine.

Defines the unified result contracts, decision policies, risk levels, and component
statuses coordinating Phase 4 Machine Learning and Phase 5 Rule-Based detection.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class Decision(str, Enum):
    """Recommended defensive action policy."""
    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class RiskLevel(str, Enum):
    """Categorical risk assessment level."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ComponentStatus(str, Enum):
    """Operating status of an individual detection component."""
    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    DEGRADED = "DEGRADED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class MLDetectionResult:
    """Detection results from the Phase 4 Supervised ML model."""
    model_id: str
    model_version: str
    malicious_probability: float
    predicted_class: int
    operating_threshold: float = 0.21
    inference_time_ms: float = 0.0
    status: ComponentStatus = ComponentStatus.AVAILABLE
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "model_id": self.model_id,
            "model_version": self.model_version,
            "malicious_probability": round(self.malicious_probability, 6),
            "predicted_class": self.predicted_class,
            "operating_threshold": self.operating_threshold,
            "inference_time_ms": round(self.inference_time_ms, 4),
            "status": self.status.value,
            "error_message": self.error_message,
        }


@dataclass(frozen=True)
class RuleDetectionResult:
    """Detection results from the Phase 5 Deterministic Rule Engine."""
    match_count: int
    matched_rule_ids: List[str]
    highest_severity: Optional[str]
    max_confidence: float
    rule_score: float
    independent_categories: List[str]
    matches: List[Dict[str, Any]]
    execution_time_ms: float = 0.0
    status: ComponentStatus = ComponentStatus.AVAILABLE
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "match_count": self.match_count,
            "matched_rule_ids": list(self.matched_rule_ids),
            "highest_severity": self.highest_severity,
            "max_confidence": round(self.max_confidence, 4),
            "rule_score": round(self.rule_score, 2),
            "independent_categories": list(self.independent_categories),
            "matches": self.matches,
            "execution_time_ms": round(self.execution_time_ms, 4),
            "status": self.status.value,
            "error_message": self.error_message,
        }


@dataclass(frozen=True)
class MergedEvidence:
    """Consolidated, deduplicated detection evidence from both components."""
    primary_signals: List[str]
    supporting_signals: List[str]
    conflicting_signals: List[str]
    evidence_snippets: List[str]
    matched_spans: List[Dict[str, Any]]
    has_override: bool = False
    override_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "primary_signals": list(self.primary_signals),
            "supporting_signals": list(self.supporting_signals),
            "conflicting_signals": list(self.conflicting_signals),
            "evidence_snippets": list(self.evidence_snippets),
            "matched_spans": self.matched_spans,
            "has_override": self.has_override,
            "override_reason": self.override_reason,
        }


@dataclass(frozen=True)
class HybridDetectionResult:
    """Unified hybrid detection output combining ML predictions and rule matches."""
    input_id: Optional[str]
    input_length: int
    timestamp: str
    engine_version: str
    hybrid_risk_score: float
    risk_level: RiskLevel
    decision: Decision
    decision_explanation: str
    is_blocked: bool
    ml_result: MLDetectionResult
    rule_result: RuleDetectionResult
    evidence: MergedEvidence
    total_latency_ms: float
    degraded_mode: bool = False
    warnings: List[str] = field(default_factory=list)
    anomaly_result: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        result_dict = {
            "input_id": self.input_id,
            "input_length": self.input_length,
            "timestamp": self.timestamp,
            "engine_version": self.engine_version,
            "hybrid_risk_score": round(self.hybrid_risk_score, 2),
            "risk_level": self.risk_level.value,
            "decision": self.decision.value,
            "decision_explanation": self.decision_explanation,
            "is_blocked": self.is_blocked,
            "ml_result": self.ml_result.to_dict(),
            "rule_result": self.rule_result.to_dict(),
            "evidence": self.evidence.to_dict(),
            "total_latency_ms": round(self.total_latency_ms, 4),
            "degraded_mode": self.degraded_mode,
            "warnings": list(self.warnings),
            "anomaly_result": (
                self.anomaly_result.to_dict()
                if self.anomaly_result is not None and hasattr(self.anomaly_result, "to_dict")
                else None
            ),
        }
        return result_dict
