"""Tests for the end-to-end Hybrid Detection Engine."""

import pytest

from ml.src.hybrid.hybrid_engine import HybridDetectionEngine
from ml.src.hybrid.risk_result import Decision, RiskLevel


def test_hybrid_engine_analyze_benign():
    """Verify end-to-end analysis of a benign SQL query."""
    engine = HybridDetectionEngine()
    result = engine.analyze(
        input_text="SELECT user_id, email FROM users WHERE department_id = 42;",
        input_id="req-benign-01",
    )

    assert result.input_id == "req-benign-01"
    assert result.input_length > 0
    assert result.engine_version == "1.0.0"
    assert result.decision in [Decision.ALLOW, Decision.MONITOR]
    assert result.is_blocked is False
    assert result.risk_level in [RiskLevel.LOW, RiskLevel.MEDIUM]
    assert result.hybrid_risk_score < 40.0
    assert result.total_latency_ms > 0.0
    assert result.degraded_mode is False


def test_hybrid_engine_analyze_obvious_sqli():
    """Verify end-to-end analysis of a clear SQL injection attack."""
    engine = HybridDetectionEngine()
    result = engine.analyze(
        input_text="' UNION SELECT null, username, password FROM administrators --",
        input_id="req-attack-01",
    )

    assert result.input_id == "req-attack-01"
    assert result.decision == Decision.BLOCK
    assert result.is_blocked is True
    assert result.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
    assert result.hybrid_risk_score >= 70.0
    assert result.rule_result.match_count > 0
    assert result.ml_result.malicious_probability >= 0.21


def test_hybrid_engine_analyze_batch():
    """Verify batch processing produces matching results with custom input IDs."""
    engine = HybridDetectionEngine()
    queries = [
        "SELECT COUNT(*) FROM orders WHERE status = 'pending';",
        "admin' --",
        "SELECT * FROM inventory WHERE stock > 10;",
    ]
    ids = ["id-1", "id-2", "id-3"]

    results = engine.analyze_batch(queries, input_ids=ids)
    assert len(results) == 3

    assert results[0].input_id == "id-1"
    assert results[0].decision in [Decision.ALLOW, Decision.MONITOR]
    assert results[0].is_blocked is False

    assert results[1].input_id == "id-2"
    assert results[1].decision == Decision.BLOCK
    assert results[1].is_blocked is True

    assert results[2].input_id == "id-3"
    assert results[2].decision in [Decision.ALLOW, Decision.MONITOR]
    assert results[2].is_blocked is False


def test_hybrid_engine_edge_cases():
    """Verify resilience against empty, None, and long inputs."""
    engine = HybridDetectionEngine()

    res_none = engine.analyze(None)
    assert res_none.decision == Decision.ALLOW
    assert res_none.is_blocked is False

    res_empty = engine.analyze("")
    assert res_empty.decision == Decision.ALLOW
    assert res_empty.is_blocked is False

    long_str = "SELECT " + ", ".join([f"col_{i}" for i in range(50)]) + " FROM items WHERE category = 'active';"
    res_long = engine.analyze(long_str)
    assert res_long.decision in [Decision.ALLOW, Decision.MONITOR]
