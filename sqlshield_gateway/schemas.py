"""Shared detection wire contracts. No application, database or ML imports."""

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DBMSContextEnum(str, Enum):
    """Supported target DBMS dialects."""

    ANY = "ANY"
    MYSQL = "MYSQL"
    POSTGRESQL = "POSTGRESQL"
    MSSQL = "MSSQL"
    ORACLE = "ORACLE"


class RiskLevelEnum(str, Enum):
    """Hybrid risk classification levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DecisionEnum(str, Enum):
    """Authoritative Phase 6 policy actions."""

    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class MLComponentResult(BaseModel):
    """Supervised ML model prediction details."""

    model_config = ConfigDict(protected_namespaces=())

    model_id: str = Field(..., description="Machine learning model identifier")
    model_version: str = Field(..., description="Model version")
    predicted_class: int = Field(..., description="Predicted class (0: Benign, 1: Malicious)")
    malicious_probability: float = Field(..., description="Calibrated malicious probability P(y=1|x)")
    confidence: float = Field(..., description="Classification confidence")
    operating_threshold: float = Field(default=0.21, description="Decision threshold tau*")
    inference_time_ms: float = Field(..., description="ML inference latency in milliseconds")
    status: str = Field(..., description="Component status: AVAILABLE, DEGRADED, ERROR")
    error_message: str | None = Field(default=None, description="Error message if inference failed")
    prediction: int | None = Field(default=None, description="Alias for predicted_class")
    probability: float | None = Field(default=None, description="Alias for malicious_probability")


class RuleMatchDetail(BaseModel):
    """Structured details of an individual rule match."""

    rule_id: str = Field(..., description="Deterministic rule identifier (e.g. RULE-SQLI-001)")
    rule_name: str = Field(..., description="Human-readable rule name")
    category: str = Field(..., description="Rule category")
    severity: str = Field(..., description="Severity rating (CRITICAL, HIGH, MEDIUM, LOW)")
    confidence: float = Field(..., description="Rule engineering confidence score (0.0 to 1.0)")
    matched_pattern: str = Field(..., description="Description of the specific pattern matched")
    evidence_summary: str = Field(..., description="Redacted evidence summary")
    start_offset: int | None = Field(default=None, description="0-indexed start character offset")
    end_offset: int | None = Field(default=None, description="0-indexed end character offset")
    dbms_scope: list[str] = Field(default_factory=list, description="Target DBMS applicability")


class RuleComponentResult(BaseModel):
    """Deterministic rule-based detection results."""

    is_malicious: bool = Field(..., description="True if any enabled rule triggered")
    match_count: int = Field(..., description="Total number of rule matches")
    highest_severity: str = Field(..., description="Highest severity rating among matches")
    rules_evaluated: int = Field(default=15, description="Number of rules evaluated")
    evaluation_time_ms: float = Field(..., description="Rule evaluation latency in milliseconds")
    status: str = Field(..., description="Component status: AVAILABLE, DEGRADED, ERROR")
    matches: list[RuleMatchDetail] = Field(default_factory=list, description="List of matched rules")
    error_message: str | None = Field(default=None, description="Error message if evaluation failed")
    matched: bool | None = Field(default=None, description="Alias for is_malicious")


class AnomalyComponentResult(BaseModel):
    """Unsupervised Isolation Forest anomaly detection result (Observation Mode)."""

    model_config = ConfigDict(protected_namespaces=())

    model_id: str = Field(..., description="Anomaly detector model identifier")
    model_version: str = Field(..., description="Detector version")
    is_anomaly: bool = Field(..., description="True if anomaly score crosses decision boundary")
    raw_score: float = Field(..., description="Raw decision score from Isolation Forest")
    anomaly_score: float = Field(..., description="Paper anomaly score s(x) in [0, 1]")
    normalized_score: float = Field(..., description="Normalized anomaly score in [0, 1]")
    threshold: float = Field(..., description="Decision threshold")
    observation_mode: bool = Field(default=True, description="Always True; operates in non-blocking observation mode")
    weight: float = Field(default=0.0, description="Risk weight (0.00 in passive observation mode)")
    inference_time_ms: float = Field(..., description="Anomaly inference latency in milliseconds")
    status: str = Field(..., description="Component status: AVAILABLE, DEGRADED, ERROR")
    top_deviating_features: list[dict[str, Any]] = Field(
        default_factory=list, description="Top features deviating from training baseline"
    )
    error_message: str | None = Field(default=None, description="Error message if inference failed")


class MergedEvidenceSchema(BaseModel):
    """Consolidated evidence from ML and rule-based detectors."""

    primary_signals: list[str] = Field(default_factory=list, description="Dominant detection signals")
    supporting_signals: list[str] = Field(default_factory=list, description="Corroborating detection signals")
    conflicting_signals: list[str] = Field(default_factory=list, description="Contradicting signals")
    evidence_snippets: list[str] = Field(default_factory=list, description="Key extracted evidence snippets")
    matched_spans: list[dict[str, Any]] = Field(default_factory=list, description="Character offsets and matches")
    has_override: bool = Field(default=False, description="True if heuristic or rule override was applied")
    override_reason: str | None = Field(default=None, description="Explanation for policy override if applied")
    primary_indicators: list[str] = Field(default_factory=list, description="Backward compatibility alias")
    supporting_indicators: list[str] = Field(default_factory=list, description="Backward compatibility alias")
    conflicting_indicators: list[str] = Field(default_factory=list, description="Backward compatibility alias")


class DetectionResponse(BaseModel):
    """Comprehensive hybrid detection verdict and forensic audit response."""

    request_id: str = Field(..., description="Unique tracking identifier for this detection request")
    timestamp: datetime = Field(..., description="Timestamp of evaluation in UTC")
    status: str = Field(..., description="Execution status: success or error")
    input_length: int = Field(..., description="Character length of evaluated input")
    hybrid_risk_score: float = Field(..., description="Authoritative Phase 6 risk score (0.0 to 100.0)")
    risk_level: RiskLevelEnum = Field(..., description="Risk category: LOW, MEDIUM, HIGH, CRITICAL")
    decision: DecisionEnum = Field(..., description="Authoritative policy decision: ALLOW, MONITOR, REVIEW, BLOCK")
    decision_explanation: str = Field(..., description="Human-readable rationale for the policy verdict")
    is_blocked: bool = Field(..., description="True if decision is BLOCK, signaling request rejection")
    ml_result: MLComponentResult = Field(..., description="Supervised ML component output")
    rule_result: RuleComponentResult = Field(..., description="Deterministic rule component output")
    anomaly_result: AnomalyComponentResult | None = Field(
        default=None, description="Isolation Forest anomaly output (observation mode)"
    )
    evidence: MergedEvidenceSchema = Field(..., description="Consolidated multi-model evidence")
    total_latency_ms: float = Field(..., description="End-to-end engine latency in milliseconds")
    degraded_mode: bool = Field(..., description="True if one or more components operated in degraded state")
    warnings: list[str] = Field(default_factory=list, description="Operational warnings or degradation notes")
    final_decision: DecisionEnum | None = Field(default=None, description="Alias for decision")
    risk_score: float | None = Field(default=None, description="Alias for hybrid_risk_score")
    query_length: int | None = Field(default=None, description="Alias for input_length")
