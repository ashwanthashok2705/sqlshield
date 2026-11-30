"""Tests for the Rule Engine Adapter."""

import pytest

from ml.src.hybrid.risk_config import HybridRiskConfig
from ml.src.hybrid.risk_result import ComponentStatus
from ml.src.hybrid.rule_adapter import RuleEngineAdapter
from ml.src.rules import RuleEngine


def test_rule_adapter_initialization():
    """Verify default initialization and availability."""
    adapter = RuleEngineAdapter()
    assert adapter.is_available is True
    assert isinstance(adapter.rule_engine, RuleEngine)


def test_rule_adapter_benign_query():
    """Verify evaluation of a benign query produces 0 matches and 0 score."""
    adapter = RuleEngineAdapter()
    res = adapter.evaluate("SELECT name, email FROM customers WHERE active = 1;")

    assert res.status == ComponentStatus.AVAILABLE
    assert res.match_count == 0
    assert res.matched_rule_ids == []
    assert res.highest_severity is None
    assert res.rule_score == 0.0
    assert res.independent_categories == []
    assert res.matches == []
    assert res.execution_time_ms > 0.0


def test_rule_adapter_tautology_attack():
    """Verify evaluation of a tautology attack triggers rules and calculates score."""
    adapter = RuleEngineAdapter()
    res = adapter.evaluate("SELECT * FROM users WHERE user = 'admin' OR 1=1 --")

    assert res.status == ComponentStatus.AVAILABLE
    assert res.match_count >= 1
    assert any("001" in rid or "tautology" in cat for rid in res.matched_rule_ids for cat in res.independent_categories)
    assert res.rule_score > 0.0
    assert res.max_confidence > 0.0


def test_rule_adapter_category_diversity():
    """Verify multiple independent categories award diversity bonus."""
    adapter = RuleEngineAdapter()
    # Payload with comment termination and tautology injection
    res = adapter.evaluate("SELECT * FROM users WHERE username = 'admin' OR 1=1--")

    assert res.status == ComponentStatus.AVAILABLE
    assert res.match_count >= 2
    # Expect tautology and comment termination
    assert len(res.independent_categories) >= 2


def test_rule_adapter_batch_evaluation():
    """Verify batch evaluation against multiple queries."""
    adapter = RuleEngineAdapter()
    queries = [
        "SELECT 1;",
        "SELECT * FROM users WHERE username = 'admin' OR 1=1--",
        "SELECT * FROM items WHERE category = 'books';",
    ]
    batch_res = adapter.evaluate_batch(queries)

    assert len(batch_res) == 3
    assert batch_res[0].match_count == 0
    assert batch_res[1].match_count >= 1
    assert batch_res[2].match_count == 0


def test_rule_adapter_unavailable_fallback():
    """Verify graceful handling when rule engine is marked unavailable."""
    adapter = RuleEngineAdapter()
    adapter._is_available = False

    res = adapter.evaluate("' OR 1=1 --")
    assert res.status == ComponentStatus.UNAVAILABLE
    assert res.match_count == 0
    assert res.rule_score == 0.0
    assert "unavailable" in (res.error_message or "").lower()
