"""Tests for the RuleEngine orchestrator, execution bounds, and configuration."""

from ml.src.rules.rule_base import RuleCategory, Severity
from ml.src.rules.rule_config import RuleEngineConfig
from ml.src.rules.rule_engine import RuleEngine


def test_rule_engine_basic_analyze():
    """Verify single input analysis and match properties."""
    engine = RuleEngine()
    result = engine.analyze(
        "SELECT * FROM users WHERE id = 1 OR 1=1--",
        input_id="req-123",
    )
    assert result.input_id == "req-123"
    assert result.has_matches is True
    assert result.match_count >= 1
    assert result.highest_severity in [Severity.HIGH, Severity.CRITICAL]
    assert result.execution_time_ms >= 0.0
    assert result.engine_version == "1.0.0"

    d = result.to_dict()
    assert d["input_id"] == "req-123"
    assert d["has_matches"] is True
    assert isinstance(d["matches"], list)


def test_rule_engine_batch_analyze():
    """Verify batch processing of multiple inputs."""
    engine = RuleEngine()
    inputs = [
        "SELECT * FROM users WHERE id = 1",  # Benign
        "SELECT * FROM users WHERE id = 1 OR 1=1--",  # Malicious
        "SELECT * FROM items UNION SELECT 1, 2, 3",  # Malicious
    ]
    results = engine.analyze_batch(inputs, input_ids=["q1", "q2", "q3"])

    assert len(results) == 3
    assert results[0].has_matches is False
    assert results[1].has_matches is True
    assert results[2].has_matches is True


def test_rule_engine_robustness_empty_and_null():
    """Verify empty, whitespace, and None inputs handle safely."""
    engine = RuleEngine()

    res_none = engine.analyze(None)
    assert res_none.has_matches is False
    assert res_none.match_count == 0

    res_empty = engine.analyze("")
    assert res_empty.has_matches is False
    assert res_empty.match_count == 0

    res_spaces = engine.analyze("   \t  \n  ")
    assert res_spaces.has_matches is False
    assert res_spaces.match_count == 0


def test_rule_engine_max_input_length_truncation():
    """Verify oversized inputs are bounded to prevent ReDoS."""
    config = RuleEngineConfig(max_input_length=50)
    engine = RuleEngine(config=config)

    # 1000 characters with injection only at the very end
    long_input = "a" * 80 + " OR 1=1--"
    res = engine.analyze(long_input)
    # The injection occurs after index 50, so truncation means it should not match
    assert res.has_matches is False
    assert res.input_length == len(long_input)


def test_rule_engine_category_filtering():
    """Verify category filtering restricts rule execution."""
    config = RuleEngineConfig(category_filter={RuleCategory.TIME_BASED})
    engine = RuleEngine(config=config)

    # Tautology input should not trigger when only TIME_BASED is enabled
    res = engine.analyze("SELECT * FROM users WHERE id = 1 OR 1=1--")
    assert res.has_matches is False

    # Time based input should trigger
    res_time = engine.analyze("SELECT * FROM users WHERE id = 1 AND SLEEP(5)")
    assert res_time.has_matches is True
    assert res_time.matches[0].category == RuleCategory.TIME_BASED


def test_rule_engine_min_severity_filtering():
    """Verify minimum severity threshold suppresses lower-severity matches."""
    config = RuleEngineConfig(min_severity=Severity.CRITICAL)
    engine = RuleEngine(config=config)

    # RULE-SQLI-007 is MEDIUM, should be filtered out
    res_med = engine.analyze("SELECT * FROM tbl WHERE code = 0x61646d696e")
    assert res_med.has_matches is False

    # UNION SELECT is CRITICAL, should match
    res_crit = engine.analyze("SELECT * FROM items UNION SELECT 1, 2, 3")
    assert res_crit.has_matches is True


def test_rule_engine_disabled_rules():
    """Verify explicitly disabled rules do not trigger."""
    config = RuleEngineConfig(disabled_rule_ids={"RULE-SQLI-001"})
    engine = RuleEngine(config=config)

    res = engine.analyze("SELECT * FROM users WHERE id = 1 OR 1=1")
    matched_ids = [m.rule_id for m in res.matches]
    assert "RULE-SQLI-001" not in matched_ids


def test_rule_engine_determinism():
    """Verify same input and configuration always yield identical results."""
    engine = RuleEngine()
    payload = "SELECT * FROM users WHERE user = 'admin' UNION SELECT username, password FROM auth--"

    res1 = engine.analyze(payload)
    res2 = engine.analyze(payload)

    assert res1.has_matches == res2.has_matches
    assert res1.match_count == res2.match_count
    assert [m.rule_id for m in res1.matches] == [m.rule_id for m in res2.matches]
    assert res1.highest_severity == res2.highest_severity
