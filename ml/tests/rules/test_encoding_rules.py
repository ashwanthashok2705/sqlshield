"""Tests for Encoded and Obfuscated SQL Injection detection rules."""

from ml.src.rules.rule_categories.encoding_rules import EncodingObfuscationRule


def test_encoding_obfuscation_positive_cases():
    """Verify detection of hex literals in SQL, URL-encoded tokens, and CHAR chains."""
    rule = EncodingObfuscationRule()

    positive_cases = [
        "SELECT * FROM users WHERE CONCAT(0x7162787871, username, 0x71716a7171)",
        "SELECT * FROM items WHERE code = 0x61646d696e",
        "SELECT * FROM products WHERE name LIKE 0x666f6f",
        "SELECT%20*%20FROM%20users%20WHERE%20id=1%27%20OR%201=1",
        "SELECT * FROM users WHERE name = %27admin%27",
        "SELECT * FROM users WHERE pass = CHAR(97)+CHAR(100)+CHAR(109)+CHAR(105)+CHAR(110)",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-007"


def test_encoding_negative_cases():
    """Verify legitimate text without SQL hex or encoded delimiters is not flagged."""
    rule = EncodingObfuscationRule()

    negative_cases = [
        "SELECT * FROM users WHERE email = 'test@example.com'",
        "SELECT * FROM metrics WHERE change_pct = 15.5",
        "SELECT * FROM logs WHERE tag = '0x1'",  # too short for SQL hex string
    ]
    for query in negative_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) == 0, f"False positive on: {query}"
