"""Tests for SQL comment injection and comment-based bypass rules."""

from ml.src.rules.rule_categories.comment_rules import (
    CommentInjectionRule,
    InlineCommentObfuscationRule,
)


def test_comment_termination_positive():
    """Verify detection of trailing comment truncators."""
    rule = CommentInjectionRule()

    positive_cases = [
        "SELECT * FROM users WHERE username = 'admin'--",
        "SELECT * FROM users WHERE id = 1-- comment",
        "SELECT * FROM items WHERE cat = 'books'#",
        "SELECT * FROM auth WHERE user = 'admin'/*",
        "SELECT * FROM tbl WHERE x = 1--admin",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-003"


def test_comment_inside_quotes_not_flagged():
    """Verify comments inside string literals do not trigger false positives."""
    rule = CommentInjectionRule()

    negative_cases = [
        "SELECT * FROM articles WHERE title = 'Step 1 -- Introduction'",
        "SELECT * FROM notes WHERE content = 'Issue #123 fixed'",
        "SELECT * FROM code_samples WHERE snippet = '/* test comment */'",
        "INSERT INTO comments (body) VALUES ('-- this is a blog comment --')",
    ]
    for query in negative_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) == 0, f"False positive on: {query}"


def test_inline_comment_obfuscation():
    """Verify detection of comment-before-parentheses and keyword splitting."""
    rule = InlineCommentObfuscationRule()

    positive_cases = [
        "SELECT/**/(1) FROM dual",
        "MAKE_SET/**/(1, 2)",
        "SELECT UN/**/ION SELECT 1",
        "SELECT * FR/**/OM users",
    ]
    for query in positive_cases:
        matches = rule.evaluate(query, query)
        assert len(matches) > 0, f"Failed to match: {query}"
        assert matches[0].rule_id == "RULE-SQLI-015"
