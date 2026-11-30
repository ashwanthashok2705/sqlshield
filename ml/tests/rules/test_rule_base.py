"""Tests for rule base classes, enums, and result contracts."""

import pytest
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class DummyTestRule(BaseRule):
    rule_id = "RULE-TEST-001"
    rule_name = "Dummy Test Rule"
    category = RuleCategory.TAUTOLOGY
    severity = Severity.MEDIUM
    confidence = 0.80
    description = "A dummy rule for testing base functionality."
    dbms_scope = ["MYSQL", "POSTGRESQL"]

    def evaluate(self, raw_text, normalized_text, context=None):
        if "trigger" in raw_text:
            return [
                self.create_match(
                    matched_pattern="trigger word detected",
                    evidence_summary="Found trigger in text.",
                    start_offset=raw_text.find("trigger"),
                    end_offset=raw_text.find("trigger") + 7,
                    matched_text="trigger",
                )
            ]
        return []


def test_severity_ordering():
    """Verify Severity enum implements strict logical ordering."""
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW > Severity.INFO
    assert Severity.CRITICAL >= Severity.CRITICAL
    assert Severity.INFO < Severity.LOW
    assert Severity.LOW <= Severity.LOW


def test_rule_match_serialization():
    """Verify RuleMatch to_dict serialization matches specification."""
    match = RuleMatch(
        rule_id="RULE-SQLI-001",
        rule_name="Boolean Tautology Injection",
        category=RuleCategory.TAUTOLOGY,
        severity=Severity.HIGH,
        confidence=0.90,
        matched_pattern="Numeric identity comparison",
        evidence_summary="Found OR 1=1 in query.",
        start_offset=10,
        end_offset=18,
        matched_text="OR 1=1",
        dbms_scope=["ANY"],
        recommendation="Use parameterized queries.",
    )
    d = match.to_dict()
    assert d["rule_id"] == "RULE-SQLI-001"
    assert d["category"] == "tautology"
    assert d["severity"] == "HIGH"
    assert d["confidence"] == 0.90
    assert d["start_offset"] == 10
    assert d["end_offset"] == 18
    assert d["matched_text"] == "OR 1=1"
    assert "ANY" in d["dbms_scope"]


def test_base_rule_subclassing_and_evaluation():
    """Verify custom rule evaluation and match creation."""
    rule = DummyTestRule()
    assert rule.rule_id == "RULE-TEST-001"
    assert rule.enabled is True

    matches = rule.evaluate("safe query text", "safe query text")
    assert len(matches) == 0

    triggered = rule.evaluate("some trigger payload", "some trigger payload")
    assert len(triggered) == 1
    assert triggered[0].rule_id == "RULE-TEST-001"
    assert triggered[0].start_offset == 5
    assert triggered[0].end_offset == 12


def test_base_rule_overrides_and_validation():
    """Verify confidence and severity overrides and validation."""
    rule = DummyTestRule(confidence_override=0.99, severity_override=Severity.CRITICAL)
    assert rule.confidence == 0.99
    assert rule.severity == Severity.CRITICAL

    with pytest.raises(ValueError):
        DummyTestRule(confidence_override=1.5)

    with pytest.raises(ValueError):
        DummyTestRule(confidence_override=-0.1)


def test_dbms_applicability():
    """Verify DBMS scope filtering logic."""
    rule = DummyTestRule()
    assert rule.is_applicable_for_dbms(None) is True
    assert rule.is_applicable_for_dbms("mysql") is True
    assert rule.is_applicable_for_dbms("POSTGRESQL") is True
    assert rule.is_applicable_for_dbms("oracle") is False
    assert rule.is_applicable_for_dbms("mssql") is False
