"""Tests for Suspicious SQL Structure detection rules."""

from ml.src.rules.rule_categories.suspicious_structure_rules import (
    QuoteParenthesisEscapeRule,
    SuspiciousFunctionNestingRule,
)


def test_quote_parenthesis_escape():
    """Verify detection of breakout delimiters in injection contexts."""
    rule = QuoteParenthesisEscapeRule()

    positive_cases = [
        "INSERT INTO tbl VALUES ('val') AND 1=1--')",
        "INSERT INTO tbl VALUES ('val\") OR 1=1--')",
        "INSERT INTO airport VALUES ('BR-1817) AND 6104 LIKE 4803-- kswl')",
        "INSERT INTO airport VALUES ('DE-0285) AS GQLa WHERE 1199 LIKE 1199')",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-012"


def test_suspicious_function_nesting():
    """Verify detection of extraction primitives like MAKE_SET, ELT, and 2*(IF(...))."""
    rule = SuspiciousFunctionNestingRule()

    positive_cases = [
        "SELECT MAKE_SET(1, 'a', 'b')",
        "SELECT ELT(1, 'val1', 'val2')",
        "SELECT 2*(IF((SELECT 1)=1, 10, 20))",
        "SELECT ORD(MID((SELECT user()), 1, 1))",
        "SELECT ASCII(SUBSTRING((SELECT user()), 1, 1))",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-013"
