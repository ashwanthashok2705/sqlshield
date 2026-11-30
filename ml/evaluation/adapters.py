"""Adapters consume caller-owned objects; no artifact loader, fit or startup path."""

import math
import re
from dataclasses import dataclass
from typing import Any, Literal

from ml.evaluation.data import EvaluationError


@dataclass(frozen=True)
class Identity:
    name: str
    evidence: Literal["FIXTURE", "SOURCE_RULES", "TRUSTED_REAL"]
    artifact_trust: str = "NOT_ESTABLISHED"

    def __post_init__(self):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", self.name) or self.evidence not in {
            "FIXTURE",
            "SOURCE_RULES",
            "TRUSTED_REAL",
        }:
            raise EvaluationError("Invalid component identity.")


@dataclass(frozen=True)
class RealEvaluationPermission:
    """Caller records independently obtained approval, never a trust auto-detector.

    No CLI creates this record. Supplying identifiers cannot establish provenance;
    an operator must verify those external records before passing an approved object.
    """

    approval_reference: str
    trusted_manifest_reference: str

    def __post_init__(self):
        if any(
            not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", v)
            for v in (self.approval_reference, self.trusted_manifest_reference)
        ):
            raise EvaluationError("Explicit external approval and trusted manifest references are required.")


@dataclass(frozen=True)
class Prediction:
    label: int | None = None
    probability: float | None = None
    risk_score: float | None = None
    decision: str | None = None
    rule_ids: tuple[str, ...] = ()
    anomaly_score: float | None = None
    anomaly_threshold: float | None = None
    healthy: bool = True
    failure: str | None = None

    def __post_init__(self):
        if type(self.healthy) is not bool or self.failure not in {
            None,
            "invalid_input",
            "invalid_or_failed_component_output",
            "component_unavailable",
            "component_degraded",
        }:
            raise EvaluationError("Invalid bounded prediction status or failure category.")
        if self.label is not None and (type(self.label) is not int or self.label not in (0, 1)):
            raise EvaluationError("Invalid binary component prediction.")
        for score, upper in ((self.probability, 1), (self.risk_score, 100), (self.anomaly_score, 1)):
            if score is not None and (
                type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= upper
            ):
                raise EvaluationError("Invalid component numeric output.")
        if self.anomaly_threshold is not None and (
            type(self.anomaly_threshold) not in (int, float) or not math.isfinite(self.anomaly_threshold)
        ):
            raise EvaluationError("Invalid anomaly threshold.")
        if self.decision not in {None, "ALLOW", "MONITOR", "REVIEW", "BLOCK"}:
            raise EvaluationError("Unknown component decision.")
        if any(re.fullmatch(r"RULE-SQLI-[0-9]{3}", r) is None for r in self.rule_ids):
            raise EvaluationError("Invalid rule identifier.")


def available(result: Any) -> bool:
    status = getattr(result, "status", None)
    return str(getattr(status, "value", status)).lower() == "available" and not getattr(result, "error_message", None)


class ComponentAdapter:
    def __init__(self, component: Any, identity: Identity):
        self.component, self.identity = component, identity

    def predict(self, text: str, *, permission: RealEvaluationPermission | None = None) -> Prediction:
        self.require_permission(permission)
        if type(text) is not str or not text.strip() or len(text) > 8192:
            return Prediction(healthy=False, failure="invalid_input")
        try:
            return self._predict(text)
        except Exception:
            return Prediction(healthy=False, failure="invalid_or_failed_component_output")

    def require_permission(self, permission: RealEvaluationPermission | None) -> None:
        if self.identity.evidence == "TRUSTED_REAL" and (
            self.identity.artifact_trust != "ESTABLISHED" or type(permission) is not RealEvaluationPermission
        ):
            raise EvaluationError(
                "Real-model evaluation remains blocked pending independently verified trust and approval."
            )

    def _predict(self, text: str) -> Prediction:
        raise NotImplementedError


class SVMAdapter(ComponentAdapter):
    """Delegates raw input to the existing MLModelAdapter.predict contract.

    Production's fitted pipeline/process_single and calibrated model remain in that
    caller-owned adapter; no duplicate feature semantics or fitting occurs here.
    """

    def _predict(self, text):
        result = self.component.predict(text)
        if not available(result):
            return Prediction(healthy=False, failure="component_unavailable")
        return Prediction(label=result.predicted_class, probability=result.malicious_probability)


class RulesAdapter(ComponentAdapter):
    def __init__(self, component, identity, *, dbms_context: str | None = None, failure_probe=None):
        super().__init__(component, identity)
        if dbms_context not in {None, "ANY", "MYSQL", "POSTGRESQL", "MSSQL", "ORACLE"}:
            raise EvaluationError("Unsupported DBMS evaluation context.")
        self.dbms_context = dbms_context
        self.failure_probe = failure_probe

    def _predict(self, text):
        result = (
            self.component.analyze(text, dbms_context=self.dbms_context)
            if self.dbms_context is not None
            else self.component.analyze(text)
        )
        if self.failure_probe is not None and self.failure_probe():
            return Prediction(healthy=False, failure="component_unavailable")
        if (
            type(result.has_matches) is not bool
            or result.match_count != len(result.matches)
            or result.has_matches != bool(result.matches)
        ):
            raise EvaluationError("Inconsistent rule output.")
        return Prediction(label=int(result.has_matches), rule_ids=tuple(sorted({m.rule_id for m in result.matches})))


class AnomalyAdapter(ComponentAdapter):
    """Anomaly classification proxy; scores are NOT calibrated probabilities."""

    def _predict(self, text):
        result = self.component.predict(text)
        if not available(result):
            return Prediction(healthy=False, failure="component_unavailable")
        if type(result.is_anomaly) is not bool:
            raise EvaluationError("Invalid anomaly classification.")
        return Prediction(
            label=int(result.is_anomaly), anomaly_score=result.anomaly_score, anomaly_threshold=result.threshold
        )


class HybridAdapter(ComponentAdapter):
    def __init__(self, component, identity, *, classification_risk_threshold: float | None = None):
        super().__init__(component, identity)
        if classification_risk_threshold is not None and (
            type(classification_risk_threshold) not in (int, float)
            or not math.isfinite(classification_risk_threshold)
            or not 0 <= classification_risk_threshold <= 100
        ):
            raise EvaluationError("Invalid analysis-only hybrid classification threshold.")
        self.classification_risk_threshold = classification_risk_threshold

    def _predict(self, text):
        result = self.component.analyze(input_text=text)
        decision = getattr(result.decision, "value", result.decision)
        if (
            not available(result.ml_result)
            or not available(result.rule_result)
            or result.degraded_mode
            or result.warnings
        ):
            return Prediction(decision=decision, healthy=False, failure="component_degraded")
        anomaly = getattr(result, "anomaly_result", None)
        if anomaly is not None and not available(anomaly):
            return Prediction(decision=decision, healthy=False, failure="component_degraded")
        label = (
            int(result.hybrid_risk_score >= self.classification_risk_threshold)
            if self.classification_risk_threshold is not None
            else None
        )
        return Prediction(
            label=label,
            risk_score=result.hybrid_risk_score,
            decision=decision,
            probability=result.ml_result.malicious_probability,
            rule_ids=tuple(sorted(set(result.rule_result.matched_rule_ids))),
        )


def source_rules(*, dbms_context: str | None = "ANY") -> RulesAdapter:
    """Explicit opt-in: this source-only engine has no model/database imports."""
    from ml.src.rules.rule_engine import RuleEngine
    from ml.src.rules.rule_registry import default_registry

    # Observe errors that production RuleEngine catches, without changing rules.
    failures = []

    class RuleProbe:
        def __init__(self, rule):
            self.rule = rule

        def __getattr__(self, name):
            return getattr(self.rule, name)

        def evaluate(self, **kwargs):
            try:
                return self.rule.evaluate(**kwargs)
            except Exception:
                failures.append(True)
                raise

    class RegistryProbe:
        def get_all(self):
            return [RuleProbe(rule) for rule in default_registry.get_all()]

    engine = RuleEngine(registry=RegistryProbe())

    class ObservedEngine:
        def analyze(self, *args, **kwargs):
            failures.clear()
            return engine.analyze(*args, **kwargs)

    name = "source_rules_" + (dbms_context.lower() if dbms_context is not None else "all")
    return RulesAdapter(
        ObservedEngine(),
        Identity(name, "SOURCE_RULES", "NOT_APPLICABLE"),
        dbms_context=dbms_context,
        failure_probe=lambda: bool(failures),
    )
