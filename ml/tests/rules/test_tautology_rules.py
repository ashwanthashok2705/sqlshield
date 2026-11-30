"""Tests for Tautology and Boolean-Based SQL Injection detection rules."""

from ml.src.rules.rule_categories.tautology_rules import (
    BooleanTautologyRule,
    LikeTautologyRule,
)


def test_boolean_tautology_numeric():
    """Verify detection of numeric tautologies (e.g. OR 1=1)."""
    rule = BooleanTautologyRule()

    positive_cases = [
        "SELECT * FROM users WHERE username = 'admin' OR 1=1--",
        "SELECT * FROM users WHERE id = 1 AND 5=5",
        "SELECT * FROM users WHERE 'a'='b' OR 100=100",
        "SELECT * FROM items WHERE cat = 'books' OR 0=0#",
        "SELECT * FROM data HAVING 1=1--",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-001"
        assert matches[0].confidence == 0.90


def test_boolean_tautology_string_and_literal():
    """Verify detection of string and boolean literal tautologies."""
    rule = BooleanTautologyRule()

    positive_cases = [
        "SELECT * FROM users WHERE username = 'admin' OR 'a'='a'",
        "SELECT * FROM users WHERE id = 'test' OR 'xyz'='xyz'--",
        "SELECT * FROM users WHERE active = 0 OR TRUE--",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"


def test_boolean_tautology_negative_cases():
    """Verify benign queries with ordinary equalities are not flagged."""
    rule = BooleanTautologyRule()

    negative_cases = [
        "SELECT * FROM users WHERE id = 1",
        "SELECT * FROM users WHERE username = 'alice' AND role_id = 2",
        "SELECT * FROM orders WHERE total > 100 AND status = 'COMPLETE'",
        "SELECT id, name FROM products WHERE category_id = 42",
        "SELECT * FROM items WHERE price = 10 AND quantity = 1",
    ]
    for query in negative_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) == 0, f"False positive on: {query}"


def test_like_tautology_rule():
    """Verify detection of LIKE-based tautologies (e.g. AND 2532 LIKE 2532)."""
    rule = LikeTautologyRule()

    positive_cases = [
        "SELECT * FROM tbl WHERE id = 1 AND 2532 LIKE 2532--",
        "SELECT * FROM tbl WHERE name = 'x' OR 4803 LIKE 4803#",
        "SELECT * FROM airport WHERE ident = 'BR' AND 'abc' LIKE 'abc'",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-014"

    # Different numbers should not trigger LIKE tautology rule
    matches_diff = rule.evaluate("SELECT * FROM tbl WHERE id = 1 AND 1234 LIKE 5678", "SELECT * FROM tbl WHERE id = 1 AND 1234 LIKE 5678")
    assert len(matches_diff) == 0
