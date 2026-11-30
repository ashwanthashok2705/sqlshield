"""Tests for Error-Based SQL Injection detection rules."""

from ml.src.rules.rule_categories.error_based_rules import ErrorBasedRule


def test_error_based_positive_cases():
    """Verify detection of EXTRACTVALUE, UPDATEXML, EXP, and CONVERT subqueries."""
    rule = ErrorBasedRule()

    positive_cases = [
        "SELECT * FROM users WHERE id = 1 AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT @@version)))",
        "SELECT * FROM items WHERE id = 1 AND UPDATEXML(1, CONCAT(0x7e, user()), 1)",
        "SELECT * FROM data WHERE id = 1 AND EXP(~(SELECT * FROM (SELECT user())a))",
        "SELECT * FROM accounts WHERE id = 1 AND GTID_SUBSET(CONCAT(0x7e, (SELECT user())), 1)",
        "SELECT * FROM users WHERE id = CONVERT(int, (SELECT user()))",
        "SELECT * FROM users WHERE id = CAST((SELECT user()) AS INT)",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-006"


def test_error_based_negative_cases():
    """Verify legitimate CAST and CONVERT without subqueries are not flagged."""
    rule = ErrorBasedRule()

    negative_cases = [
        "SELECT CAST(price AS INT) FROM products",
        "SELECT CONVERT(varchar, created_at, 120) FROM orders",
        "SELECT CAST(col AS decimal(10,2)) FROM accounts",
    ]
    for query in negative_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) == 0, f"False positive on: {query}"
