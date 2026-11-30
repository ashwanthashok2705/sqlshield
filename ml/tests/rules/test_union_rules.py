"""Tests for UNION-Based SQL Injection detection rules."""

from ml.src.rules.rule_categories.union_rules import UnionSelectRule


def test_union_select_positive_cases():
    """Verify detection of UNION SELECT and column probing."""
    rule = UnionSelectRule()

    positive_cases = [
        "SELECT * FROM products WHERE id = 1 UNION SELECT 1, 2, 3",
        "SELECT name FROM users WHERE id = 1 UNION ALL SELECT username, password FROM admin",
        "SELECT * FROM items UNION DISTINCT SELECT NULL, NULL, NULL",
        "SELECT 1 UNION SELECT NULL, 1, 'admin'",
        "SELECT * FROM news WHERE id = -1 UNION SELECT 1, table_name FROM information_schema.tables",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-002"
        assert matches[0].severity.value == "CRITICAL"
        assert matches[0].confidence == 0.95


def test_union_select_obfuscated_with_inline_comment():
    """Verify detection of UNION SELECT through normalized view."""
    rule = UnionSelectRule()

    raw = "SELECT * FROM users WHERE id = 1 UNION/**/SELECT/**/1,2,3"
    normalized = "SELECT * FROM users WHERE id = 1 UNION SELECT 1,2,3"

    matches = rule.evaluate(raw, normalized)
    assert len(matches) > 0
    assert matches[0].rule_id == "RULE-SQLI-002"


def test_union_negative_cases():
    """Verify non-UNION queries do not trigger false positives."""
    rule = UnionSelectRule()

    negative_cases = [
        "SELECT * FROM trade_unions WHERE id = 1",
        "SELECT employee_name, union_member FROM staff WHERE union_member = 1",
        "SELECT * FROM credit_union_accounts WHERE balance > 1000",
    ]
    for query in negative_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) == 0, f"False positive on: {query}"
