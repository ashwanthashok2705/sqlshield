"""Tests for Time-Based Blind SQL Injection detection rules."""

from ml.src.rules.rule_categories.time_based_rules import TimeBasedRule


def test_time_based_positive_cases():
    """Verify detection of SLEEP, pg_sleep, BENCHMARK, WAITFOR, and GET_LOCK."""
    rule = TimeBasedRule()

    positive_cases = [
        "SELECT * FROM users WHERE id = 1 AND SLEEP(5)--",
        "SELECT * FROM items WHERE id = 1 AND pg_sleep(10)",
        "SELECT * FROM data WHERE id = 1 AND BENCHMARK(5000000, MD5(1))",
        "1; WAITFOR DELAY '0:0:5'--",
        "SELECT * FROM tbl WHERE id = 1 AND GET_LOCK('my_lock', 5)",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-005"
        assert matches[0].severity.value == "CRITICAL"


def test_time_based_negative_cases():
    """Verify queries with ordinary words like sleep or delay in text are not flagged."""
    rule = TimeBasedRule()

    negative_cases = [
        "SELECT * FROM articles WHERE title LIKE '%sleep disorders%'",
        "SELECT * FROM flight_delays WHERE delay_minutes > 30",
        "SELECT * FROM benchmark_results WHERE score > 90",
    ]
    for query in negative_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) == 0, f"False positive on: {query}"
