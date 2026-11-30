"""Tests for degraded component modes and fault tolerance."""

import pytest

from ml.src.hybrid.hybrid_engine import HybridDetectionEngine
from ml.src.hybrid.ml_adapter import MLModelAdapter
from ml.src.hybrid.risk_result import ComponentStatus, Decision
from ml.src.hybrid.rule_adapter import RuleEngineAdapter


def test_ml_unavailable_degraded_mode():
    """Verify system operates in degraded mode when ML artifacts are missing."""
    bad_ml_adapter = MLModelAdapter(
        model_path="invalid/path/model.joblib",
        pipeline_path="invalid/path/pipeline.joblib",
    )
    engine = HybridDetectionEngine(ml_adapter=bad_ml_adapter)

    # Obvious attack that rules catch
    result = engine.analyze("' UNION SELECT null, username, password FROM users --")
    assert result.degraded_mode is True
    assert result.ml_result.status == ComponentStatus.UNAVAILABLE
    assert result.rule_result.status == ComponentStatus.AVAILABLE
    assert result.decision == Decision.BLOCK
    assert any("ML component unavailable" in w for w in result.warnings)


def test_rule_unavailable_degraded_mode():
    """Verify system operates in degraded mode when Rule engine is unavailable."""
    bad_rule_adapter = RuleEngineAdapter()
    bad_rule_adapter._is_available = False

    engine = HybridDetectionEngine(rule_adapter=bad_rule_adapter)

    # Obvious attack that ML model catches
    result = engine.analyze("' UNION SELECT 1, 2, 3 --")
    assert result.degraded_mode is True
    assert result.ml_result.status == ComponentStatus.AVAILABLE
    assert result.rule_result.status == ComponentStatus.UNAVAILABLE
    assert result.decision == Decision.BLOCK
    assert any("Rule component unavailable" in w for w in result.warnings)


def test_both_components_unavailable():
    """Verify that when both components fail, system returns REVIEW with warnings (never ALLOW)."""
    bad_ml_adapter = MLModelAdapter(
        model_path="invalid/path/model.joblib",
        pipeline_path="invalid/path/pipeline.joblib",
    )
    bad_rule_adapter = RuleEngineAdapter()
    bad_rule_adapter._is_available = False

    engine = HybridDetectionEngine(
        ml_adapter=bad_ml_adapter,
        rule_adapter=bad_rule_adapter,
    )

    result = engine.analyze("SELECT * FROM users WHERE id = 1;")
    assert result.degraded_mode is True
    assert result.decision == Decision.REVIEW
    assert result.is_blocked is False
    assert len(result.warnings) >= 2
    assert "degraded state" in result.decision_explanation.lower()
