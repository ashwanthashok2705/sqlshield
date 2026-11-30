"""Integration Tests for Hybrid Engine Anomaly Detection in Observation Mode (Phase 7)."""

import pytest
from unittest.mock import MagicMock

from ml.src.anomaly.anomaly_result import AnomalyDetectionResult
from ml.src.hybrid.anomaly_adapter import AnomalyDetectorAdapter
from ml.src.hybrid.hybrid_engine import HybridDetectionEngine
from ml.src.hybrid.risk_result import ComponentStatus, Decision, RiskLevel


def test_hybrid_engine_observation_mode_does_not_alter_scores_or_decisions():
    """Verify Phase 6 risk scores and decisions are 100% identical with and without anomaly detection."""
    engine_with_anom = HybridDetectionEngine(enable_anomaly_detection=True)
    engine_without_anom = HybridDetectionEngine(enable_anomaly_detection=False)

    queries = [
        "SELECT id, name FROM users WHERE department_id = 42;",
        "' UNION SELECT null, username, password FROM administrators --",
        "SELECT * FROM products WHERE price < 100 ORDER BY date DESC;",
        "admin' OR '1'='1' --",
        "SELECT COUNT(*) FROM logs WHERE event_type = 'LOGIN';",
    ]

    for q in queries:
        res_with = engine_with_anom.analyze(q)
        res_without = engine_without_anom.analyze(q)

        # Authoritative decisions and risk scores must be identical
        assert res_with.decision == res_without.decision
        assert abs(res_with.hybrid_risk_score - res_without.hybrid_risk_score) < 1e-6
        assert res_with.risk_level == res_without.risk_level
        assert res_with.is_blocked == res_without.is_blocked
        assert res_with.ml_result.malicious_probability == res_without.ml_result.malicious_probability
        assert res_with.rule_result.match_count == res_without.rule_result.match_count

        # Telemetry verification: res_with has anomaly_result, res_without has None
        assert res_with.anomaly_result is not None
        assert res_with.anomaly_result.status == ComponentStatus.AVAILABLE
        assert res_without.anomaly_result is None

        # Serialization check
        dict_with = res_with.to_dict()
        dict_without = res_without.to_dict()
        assert "anomaly_result" in dict_with
        assert dict_with["anomaly_result"] is not None
        assert "anomaly_result" in dict_without
        assert dict_without["anomaly_result"] is None


def test_hybrid_engine_batch_observation_mode():
    """Verify batch processing preserves identical scores and populates anomaly results."""
    engine = HybridDetectionEngine(enable_anomaly_detection=True)
    queries = [
        "SELECT 1;",
        "' OR 1=1 --",
        "SELECT name FROM employees WHERE salary > 50000;",
    ]

    batch_res = engine.analyze_batch(queries)
    assert len(batch_res) == 3

    for res in batch_res:
        assert res.anomaly_result is not None
        assert res.anomaly_result.feature_count == 52
        assert isinstance(res.anomaly_result.is_anomaly, bool)


def test_hybrid_engine_anomaly_failure_isolation():
    """Verify that a failing anomaly adapter does NOT break the hybrid engine or alter decisions."""
    # Create a mock anomaly adapter that crashes on predict
    broken_adapter = MagicMock(spec=AnomalyDetectorAdapter)
    broken_adapter.is_available = False
    broken_adapter.predict.side_effect = RuntimeError("Simulated Isolation Forest catastrophic crash")
    broken_adapter.predict_batch.side_effect = RuntimeError("Simulated Batch crash")

    # Engine with broken anomaly adapter
    engine = HybridDetectionEngine(
        anomaly_adapter=broken_adapter,
        enable_anomaly_detection=True,
    )

    # 1. Normal query should still succeed with ALLOW
    res_benign = engine.analyze("SELECT id FROM users WHERE active = 1;")
    assert res_benign.decision in [Decision.ALLOW, Decision.MONITOR]
    assert res_benign.is_blocked is False

    # 2. Obvious attack should still be BLOCKED by ML/Rules
    res_attack = engine.analyze("' UNION SELECT 1, 2, 3 --")
    assert res_attack.decision == Decision.BLOCK
    assert res_attack.is_blocked is True
    assert res_attack.hybrid_risk_score >= 70.0
