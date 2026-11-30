"""Tests for Hybrid Engine Result Contract Serialization."""

import json
import pytest

from ml.src.hybrid.hybrid_engine import HybridDetectionEngine


def test_hybrid_result_to_dict_and_json_serializable():
    """Verify that HybridDetectionResult serializes cleanly to JSON."""
    engine = HybridDetectionEngine()
    result = engine.analyze(
        input_text="SELECT * FROM users WHERE id = 1 UNION SELECT 1, user(), version() --",
        input_id="audit-uuid-12345",
    )

    data = result.to_dict()
    assert isinstance(data, dict)

    # Required top-level contract fields
    expected_keys = [
        "input_id",
        "input_length",
        "timestamp",
        "engine_version",
        "hybrid_risk_score",
        "risk_level",
        "decision",
        "decision_explanation",
        "is_blocked",
        "ml_result",
        "rule_result",
        "evidence",
        "total_latency_ms",
        "degraded_mode",
        "warnings",
    ]
    for key in expected_keys:
        assert key in data, f"Missing required contract key: {key}"

    # Nested ML result contract
    assert "model_id" in data["ml_result"]
    assert "malicious_probability" in data["ml_result"]
    assert "operating_threshold" in data["ml_result"]

    # Nested Rule result contract
    assert "match_count" in data["rule_result"]
    assert "matched_rule_ids" in data["rule_result"]
    assert "rule_score" in data["rule_result"]

    # Nested Evidence contract
    assert "primary_signals" in data["evidence"]
    assert "evidence_snippets" in data["evidence"]
    assert "has_override" in data["evidence"]

    # Test round-trip JSON serialization
    json_str = json.dumps(data)
    assert isinstance(json_str, str)
    deserialized = json.loads(json_str)
    assert deserialized["input_id"] == "audit-uuid-12345"
    assert deserialized["decision"] == "BLOCK"
    assert deserialized["is_blocked"] is True
