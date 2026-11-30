"""Tests for evidence extraction, character offset mapping, and sensitive token redaction."""

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_config import RuleEngineConfig
from ml.src.rules.rule_engine import RuleEngine


def test_evidence_offsets_accuracy():
    """Verify start and end character offsets accurately slice the original raw text."""
    engine = RuleEngine()
    query = "SELECT * FROM users WHERE id = 100 OR 1=1--"
    res = engine.analyze(query)

    assert res.has_matches is True
    # Find the tautology match
    taut_match = next(m for m in res.matches if m.rule_id == "RULE-SQLI-001")
    assert taut_match.start_offset is not None
    assert taut_match.end_offset is not None

    extracted = query[taut_match.start_offset : taut_match.end_offset]
    assert "OR 1=1" in extracted


def test_sensitive_credential_redaction():
    """Verify sensitive tokens like passwords are redacted in evidence snippets."""
    engine = RuleEngine(config=RuleEngineConfig(redact_sensitive_evidence=True))
    query = "SELECT * FROM users WHERE password='super_secret_password_123' OR 1=1--"
    res = engine.analyze(query)

    assert res.has_matches is True
    for match in res.matches:
        assert "super_secret_password_123" not in match.matched_text


def test_evidence_sanitization_and_truncation():
    """Verify evidence snippet truncation on very long inputs."""
    long_snippet = "A" * 300
    sanitized = EvidenceExtractor.sanitize_snippet(long_snippet, max_length=100)

    assert len(sanitized) <= 100
    assert "..." in sanitized


def test_locate_span_helper():
    """Verify case-insensitive and case-sensitive substring offset location."""
    text = "SELECT * FROM users WHERE id = 1"

    start, end = EvidenceExtractor.locate_span("users", text)
    assert start == 14
    assert end == 19
    assert text[start:end] == "users"

    # Case insensitive
    start_ci, end_ci = EvidenceExtractor.locate_span("USERS", text, case_sensitive=False)
    assert start_ci == 14
    assert end_ci == 19

    # Not found
    start_none, end_none = EvidenceExtractor.locate_span("not_there", text)
    assert start_none is None
    assert end_none is None
