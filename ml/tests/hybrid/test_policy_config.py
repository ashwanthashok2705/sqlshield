"""Tests for Decision Engine Policy Configuration."""

import pytest
from ml.src.hybrid.policy_config import PolicyConfig


def test_default_policy_config():
    """Verify default policy configuration values and override rules."""
    config = PolicyConfig()
    assert config.allow_threshold == 20.0
    assert config.monitor_threshold == 40.0
    assert config.review_threshold == 70.0
    assert config.block_threshold == 70.0
    assert config.enable_high_severity_override is True
    assert "RULE-SQLI-002" in config.override_rule_ids
    assert "RULE-SQLI-004" in config.override_rule_ids
    assert config.override_min_confidence == 0.90


def test_policy_config_validation():
    """Verify non-monotonic thresholds raise ValueError."""
    with pytest.raises(ValueError, match="Thresholds must be monotonic"):
        PolicyConfig(allow_threshold=50.0, monitor_threshold=40.0)

    with pytest.raises(ValueError, match="Thresholds must be monotonic"):
        PolicyConfig(monitor_threshold=80.0, review_threshold=70.0)


def test_custom_policy_config():
    """Verify custom thresholds and overrides instantiate properly."""
    custom = PolicyConfig(
        allow_threshold=15.0,
        monitor_threshold=35.0,
        review_threshold=65.0,
        block_threshold=65.0,
        override_rule_ids={"RULE-SQLI-004"},
        override_min_confidence=0.95,
    )
    assert custom.allow_threshold == 15.0
    assert custom.block_threshold == 65.0
    assert custom.override_rule_ids == {"RULE-SQLI-004"}
