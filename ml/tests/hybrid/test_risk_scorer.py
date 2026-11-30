"""Tests for the Hybrid Risk Scorer mathematical fusion and normalization."""

import pytest
from ml.src.hybrid.risk_config import HybridRiskConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    MLDetectionResult,
    RiskLevel,
    RuleDetectionResult,
)
from ml.src.hybrid.risk_scorer import HybridRiskScorer


def test_risk_scorer_normal_fusion():
    """Verify weighted fusion of ML probability and rule score."""
    scorer = HybridRiskScorer(HybridRiskConfig(weight_ml=0.45, weight_rule=0.40, weight_category=0.15))

    ml_res = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.80,
        predicted_class=1,
        operating_threshold=0.21,
    )
    rule_res = RuleDetectionResult(
        match_count=1,
        matched_rule_ids=["RULE-SQLI-001"],
        highest_severity="HIGH",
        max_confidence=0.90,
        rule_score=72.0,
        independent_categories=["tautology"],
        matches=[],
    )

    score = scorer.calculate_score(ml_res, rule_res)
    # Expected with Priority-Aware Soft-Max:
    # base_score = max(80.0, 72.0) = 80.0
    # synergy = min(15.0, 0.15 * min(80.0, 72.0)) = 0.15 * 72.0 = 10.8
    # cat_bonus = 0.0 (single category)
    # raw_score = 80.0 + 10.8 = 90.8
    assert score == pytest.approx(90.8, abs=0.1)
    assert scorer.map_risk_level(score) == RiskLevel.CRITICAL


def test_risk_scorer_bounds_and_capping():
    """Verify risk scores never exceed 100.0 or fall below 0.0."""
    scorer = HybridRiskScorer()

    ml_extreme = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=1.0,
        predicted_class=1,
    )
    rule_extreme = RuleDetectionResult(
        match_count=5,
        matched_rule_ids=["RULE-SQLI-001", "RULE-SQLI-002", "RULE-SQLI-004"],
        highest_severity="CRITICAL",
        max_confidence=1.0,
        rule_score=100.0,
        independent_categories=["tautology", "union", "stacked_query"],
        matches=[],
    )

    score = scorer.calculate_score(ml_extreme, rule_extreme)
    assert score == 100.0

    ml_zero = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.0,
        predicted_class=0,
    )
    rule_zero = RuleDetectionResult(
        match_count=0,
        matched_rule_ids=[],
        highest_severity=None,
        max_confidence=0.0,
        rule_score=0.0,
        independent_categories=[],
        matches=[],
    )

    score_zero = scorer.calculate_score(ml_zero, rule_zero)
    assert score_zero == 0.0


def test_risk_scorer_degraded_ml_unavailable():
    """Verify fallback scaling when ML component is unavailable."""
    scorer = HybridRiskScorer()

    ml_unavail = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.0,
        predicted_class=0,
        status=ComponentStatus.UNAVAILABLE,
    )
    rule_res = RuleDetectionResult(
        match_count=1,
        matched_rule_ids=["RULE-SQLI-002"],
        highest_severity="CRITICAL",
        max_confidence=0.95,
        rule_score=95.0,
        independent_categories=["union"],
        matches=[],
        status=ComponentStatus.AVAILABLE,
    )

    score = scorer.calculate_score(ml_unavail, rule_res)
    assert score == 95.0


def test_risk_scorer_degraded_rule_unavailable():
    """Verify fallback scaling when Rule component is unavailable."""
    scorer = HybridRiskScorer()

    ml_res = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.90,
        predicted_class=1,
        status=ComponentStatus.AVAILABLE,
    )
    rule_unavail = RuleDetectionResult(
        match_count=0,
        matched_rule_ids=[],
        highest_severity=None,
        max_confidence=0.0,
        rule_score=0.0,
        independent_categories=[],
        matches=[],
        status=ComponentStatus.UNAVAILABLE,
    )

    score = scorer.calculate_score(ml_res, rule_unavail)
    assert score == 90.0


def test_risk_scorer_both_unavailable():
    """Verify graceful handling when both components are down."""
    scorer = HybridRiskScorer()

    ml_down = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.0,
        predicted_class=0,
        status=ComponentStatus.UNAVAILABLE,
    )
    rule_down = RuleDetectionResult(
        match_count=0,
        matched_rule_ids=[],
        highest_severity=None,
        max_confidence=0.0,
        rule_score=0.0,
        independent_categories=[],
        matches=[],
        status=ComponentStatus.UNAVAILABLE,
    )

    score = scorer.calculate_score(ml_down, rule_down)
    assert score == 0.0


def test_risk_level_mapping():
    """Verify categorical mapping of numeric scores."""
    assert HybridRiskScorer.map_risk_level(15.0) == RiskLevel.LOW
    assert HybridRiskScorer.map_risk_level(35.0) == RiskLevel.MEDIUM
    assert HybridRiskScorer.map_risk_level(65.0) == RiskLevel.HIGH
    assert HybridRiskScorer.map_risk_level(85.0) == RiskLevel.CRITICAL
