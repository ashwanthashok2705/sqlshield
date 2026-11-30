"""Tests for stacked query and statement chaining detection rules."""

from ml.src.rules.rule_categories.stacked_query_rules import StackedQueriesRule


def test_stacked_query_positive_cases():
    """Verify detection of semicolons followed by DDL/DML commands."""
    rule = StackedQueriesRule()

    positive_cases = [
        "SELECT * FROM users; DROP TABLE customers;--",
        "SELECT id FROM items; DELETE FROM orders WHERE 1=1",
        "1; INSERT INTO admin (user, pass) VALUES ('hacker', '123')",
        "1; UPDATE users SET role = 'admin' WHERE id = 1",
        "1; TRUNCATE TABLE logs",
        "1; ALTER TABLE users ADD COLUMN is_admin INT",
        "1; EXEC xp_cmdshell('dir')",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-004"
        assert matches[0].severity.value == "CRITICAL"


def test_semicolon_inside_quotes_not_flagged():
    """Verify semicolon inside string literals is not treated as statement stacking."""
    rule = StackedQueriesRule()

    negative_cases = [
        "SELECT * FROM logs WHERE message = 'User clicked button; DROP TABLE orders;'",
        "INSERT INTO messages (text) VALUES ('hello; DELETE FROM data')",
        "SELECT * FROM items WHERE code = 'ABC;123'",
        "SELECT id, name FROM users WHERE note = 'First; Second; Third'",
    ]
    for query in negative_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) == 0, f"False positive on: {query}"
