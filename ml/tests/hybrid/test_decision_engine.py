"""Tests for the Decision Engine policy mapping and explainability."""

import pytest

from ml.src.hybrid.decision_engine import DecisionEngine
from ml.src.hybrid.policy_config import PolicyConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    Decision,
    MLDetectionResult,
    MergedEvidence,
    RuleDetectionResult,
)


def _create_context(
    ml_prob: float = 0.05,
    ml_status: ComponentStatus = ComponentStatus.AVAILABLE,
    rule_score: float = 0.0,
    rule_status: ComponentStatus = ComponentStatus.AVAILABLE,
    rule_ids: list = None,
    highest_sev: str = None,
    has_override: bool = False,
    override_reason: str = None,
):
    ml_res = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=ml_prob,
        predicted_class=1 if ml_prob >= 0.21 else 0,
        status=ml_status,
        error_message="ML error" if ml_status != ComponentStatus.AVAILABLE else None,
    )
    rule_res = RuleDetectionResult(
        match_count=len(rule_ids or []),
        matched_rule_ids=rule_ids or [],
        highest_severity=highest_sev,
        max_confidence=0.90 if rule_ids else 0.0,
        rule_score=rule_score,
        independent_categories=["test"] if rule_ids else [],
        matches=[],
        status=rule_status,
        error_message="Rule error" if rule_status != ComponentStatus.AVAILABLE else None,
    )
    ev = MergedEvidence(
        primary_signals=[],
        supporting_signals=[],
        conflicting_signals=[],
        evidence_snippets=[],
        matched_spans=[],
        has_override=has_override,
        override_reason=override_reason,
    )
    return ml_res, rule_res, ev


def test_decision_allow():
    """Verify low risk score without rules yields ALLOW."""
    engine = DecisionEngine()
    ml_res, rule_res, ev = _create_context(ml_prob=0.02, rule_score=0.0)

    decision, explanation, is_blocked, warnings = engine.evaluate_decision(
        risk_score=5.0,
        ml_result=ml_res,
        rule_result=rule_res,
        evidence=ev,
    )

    assert decision == Decision.ALLOW
    assert is_blocked is False
    assert "ALLOW" in explanation
    assert len(warnings) == 0


def test_decision_monitor():
    """Verify score in observation band [20.0, 40.0) yields MONITOR."""
    engine = DecisionEngine()
    ml_res, rule_res, ev = _create_context(ml_prob=0.25, rule_score=0.0)

    decision, explanation, is_blocked, warnings = engine.evaluate_decision(
        risk_score=28.0,
        ml_result=ml_res,
        rule_result=rule_res,
        evidence=ev,
    )

    assert decision == Decision.MONITOR
    assert is_blocked is False
    assert "MONITOR" in explanation


def test_decision_review():
    """Verify score in elevated band [40.0, 70.0) yields REVIEW."""
    engine = DecisionEngine()
    ml_res, rule_res, ev = _create_context(ml_prob=0.55, rule_score=30.0, rule_ids=["RULE-LOW"], highest_sev="LOW")

    decision, explanation, is_blocked, warnings = engine.evaluate_decision(
        risk_score=58.0,
        ml_result=ml_res,
        rule_result=rule_res,
        evidence=ev,
    )

    assert decision == Decision.REVIEW
    assert is_blocked is False
    assert "REVIEW" in explanation


def test_decision_block():
    """Verify score >= 70.0 yields BLOCK."""
    engine = DecisionEngine()
    ml_res, rule_res, ev = _create_context(
        ml_prob=0.88,
        rule_score=85.0,
        rule_ids=["RULE-SQLI-001"],
        highest_sev="HIGH",
    )

    decision, explanation, is_blocked, warnings = engine.evaluate_decision(
        risk_score=88.0,
        ml_result=ml_res,
        rule_result=rule_res,
        evidence=ev,
    )

    assert decision == Decision.BLOCK
    assert is_blocked is True
    assert "BLOCK" in explanation


def test_decision_deterministic_override():
    """Verify deterministic high-severity override forces BLOCK even at moderate score."""
    engine = DecisionEngine()
    ml_res, rule_res, ev = _create_context(
        ml_prob=0.10,
        rule_score=60.0,
        rule_ids=["RULE-SQLI-004"],
        highest_sev="CRITICAL",
        has_override=True,
        override_reason="Critical stacked query detected.",
    )

    decision, explanation, is_blocked, warnings = engine.evaluate_decision(
        risk_score=60.0,
        ml_result=ml_res,
        rule_result=rule_res,
        evidence=ev,
    )

    assert decision == Decision.BLOCK
    assert is_blocked is True
    assert "Deterministic high-severity override" in explanation or "Critical stacked query" in explanation


def test_decision_both_unavailable():
    """Verify both components unavailable results in REVIEW and warning flag."""
    engine = DecisionEngine()
    ml_res, rule_res, ev = _create_context(
        ml_status=ComponentStatus.UNAVAILABLE,
        rule_status=ComponentStatus.UNAVAILABLE,
    )

    decision, explanation, is_blocked, warnings = engine.evaluate_decision(
        risk_score=0.0,
        ml_result=ml_res,
        rule_result=rule_res,
        evidence=ev,
    )

    assert decision == Decision.REVIEW
    assert is_blocked is False
    assert "degraded state" in explanation.lower()
    assert len(warnings) >= 1
