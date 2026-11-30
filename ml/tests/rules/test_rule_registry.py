"""Tests for central rule registry, collision prevention, and filtering."""

import pytest
from ml.src.rules.rule_base import BaseRule, RuleCategory, Severity
from ml.src.rules.rule_registry import RuleRegistry


class MockRuleA(BaseRule):
    rule_id = "RULE-MOCK-001"
    rule_name = "Mock Rule A"
    category = RuleCategory.TAUTOLOGY
    severity = Severity.HIGH
    confidence = 0.90
    description = "Mock rule A description"
    dbms_scope = ["MYSQL"]

    def evaluate(self, raw_text, normalized_text, context=None):
        return []


class MockRuleB(BaseRule):
    rule_id = "RULE-MOCK-002"
    rule_name = "Mock Rule B"
    category = RuleCategory.UNION
    severity = Severity.CRITICAL
    confidence = 0.95
    description = "Mock rule B description"
    dbms_scope = ["ANY"]

    def evaluate(self, raw_text, normalized_text, context=None):
        return []


class DuplicateIdRule(BaseRule):
    rule_id = "RULE-MOCK-001"
    rule_name = "Duplicate ID Rule"
    category = RuleCategory.COMMENT
    severity = Severity.LOW
    confidence = 0.50
    description = "Attempts to register existing ID"

    def evaluate(self, raw_text, normalized_text, context=None):
        return []


def test_registry_registration_and_lookup():
    """Verify registry correctly stores and indexes rules."""
    reg = RuleRegistry()
    assert reg.count() == 0

    rule_a = MockRuleA()
    rule_b = MockRuleB()

    reg.register(rule_a)
    reg.register(rule_b)

    assert reg.count() == 2
    assert reg.get("RULE-MOCK-001") is rule_a
    assert reg.get("RULE-MOCK-002") is rule_b
    assert reg.get("NONEXISTENT") is None


def test_registry_duplicate_rejection():
    """Verify registry refuses to overwrite existing rule IDs."""
    reg = RuleRegistry()
    reg.register(MockRuleA())

    with pytest.raises(ValueError, match="Duplicate rule ID 'RULE-MOCK-001'"):
        reg.register(DuplicateIdRule())


def test_registry_type_checking():
    """Verify non-BaseRule objects cannot be registered."""
    reg = RuleRegistry()
    with pytest.raises(TypeError, match="Rule must inherit from BaseRule"):
        reg.register("not a rule object")  # type: ignore


def test_registry_queries_by_category_severity_dbms():
    """Verify registry querying by category, severity, and DBMS target."""
    reg = RuleRegistry()
    rule_a = MockRuleA()
    rule_b = MockRuleB()
    reg.register(rule_a)
    reg.register(rule_b)

    tautologies = reg.get_by_category(RuleCategory.TAUTOLOGY)
    assert len(tautologies) == 1
    assert tautologies[0].rule_id == "RULE-MOCK-001"

    criticals = reg.get_by_severity(Severity.CRITICAL)
    assert len(criticals) == 1
    assert criticals[0].rule_id == "RULE-MOCK-002"

    mysql_rules = reg.get_by_dbms("MYSQL")
    assert len(mysql_rules) == 2  # rule_a has MYSQL, rule_b has ANY

    oracle_rules = reg.get_by_dbms("ORACLE")
    assert len(oracle_rules) == 1  # only rule_b (ANY)


def test_registry_unregistration_and_clear():
    """Verify removing rules and clearing registry."""
    reg = RuleRegistry()
    reg.register(MockRuleA())
    assert reg.count() == 1

    assert reg.unregister("RULE-MOCK-001") is True
    assert reg.count() == 0
    assert reg.unregister("RULE-MOCK-001") is False

    reg.register(MockRuleA())
    reg.register(MockRuleB())
    assert reg.count() == 2
    reg.clear()
    assert reg.count() == 0
