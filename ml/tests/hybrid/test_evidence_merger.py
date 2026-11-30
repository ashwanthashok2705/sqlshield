"""Tests for Evidence Merger and Signal Fusion."""

import pytest

from ml.src.hybrid.evidence_merger import EvidenceMerger
from ml.src.hybrid.policy_config import PolicyConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    MLDetectionResult,
    RuleDetectionResult,
)


def test_evidence_merger_benign():
    """Verify evidence merger outputs on clean input."""
    merger = EvidenceMerger()
    ml_res = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.01,
        predicted_class=0,
    )
    rule_res = RuleDetectionResult(
        match_count=0,
        matched_rule_ids=[],
        highest_severity=None,
        max_confidence=0.0,
        rule_score=0.0,
        independent_categories=[],
        matches=[],
    )

    ev = merger.merge(ml_res, rule_res)
    assert ev.has_override is False
    assert ev.override_reason is None
    assert len(ev.evidence_snippets) == 0
    assert len(ev.matched_spans) == 0
    assert len(ev.conflicting_signals) == 0


def test_evidence_merger_override_triggered():
    """Verify deterministic high-severity override is triggered on qualified rule."""
    merger = EvidenceMerger(PolicyConfig(enable_high_severity_override=True))
    ml_res = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.30,
        predicted_class=1,
    )
    rule_res = RuleDetectionResult(
        match_count=1,
        matched_rule_ids=["RULE-SQLI-004"],
        highest_severity="CRITICAL",
        max_confidence=0.95,
        rule_score=95.0,
        independent_categories=["stacked_queries"],
        matches=[
            {
                "rule_id": "RULE-SQLI-004",
                "rule_name": "Stacked Queries Injection",
                "severity": "CRITICAL",
                "confidence": 0.95,
                "matched_text": "; DROP TABLE users",
                "start_offset": 10,
                "end_offset": 28,
            }
        ],
    )

    ev = merger.merge(ml_res, rule_res)
    assert ev.has_override is True
    assert ev.override_reason is not None
    assert "RULE-SQLI-004" in ev.override_reason
    assert len(ev.primary_signals) >= 1
    assert len(ev.matched_spans) == 1


def test_evidence_merger_low_confidence_override_rejected():
    """Verify high-severity rule with lower confidence does not trigger override."""
    merger = EvidenceMerger(PolicyConfig(override_min_confidence=0.90))
    ml_res = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.15,
        predicted_class=0,
    )
    rule_res = RuleDetectionResult(
        match_count=1,
        matched_rule_ids=["RULE-SQLI-004"],
        highest_severity="CRITICAL",
        max_confidence=0.75,  # Below 0.90 threshold
        rule_score=75.0,
        independent_categories=["stacked_queries"],
        matches=[
            {
                "rule_id": "RULE-SQLI-004",
                "rule_name": "Stacked Queries Injection",
                "severity": "CRITICAL",
                "confidence": 0.75,
                "matched_text": "; sleep(5)",
                "start_offset": 5,
                "end_offset": 16,
            }
        ],
    )

    ev = merger.merge(ml_res, rule_res)
    assert ev.has_override is False
    assert ev.override_reason is None


def test_evidence_merger_span_deduplication():
    """Verify overlapping and duplicate spans are consolidated."""
    spans = [
        {"rule_id": "RULE-1", "rule_name": "R1", "severity": "HIGH", "start": 5, "end": 15, "text": "UNION SELECT"},
        {"rule_id": "RULE-2", "rule_name": "R2", "severity": "HIGH", "start": 8, "end": 20, "text": "SELECT *"},
        {"rule_id": "RULE-3", "rule_name": "R3", "severity": "LOW", "start": 30, "end": 35, "text": "--"},
    ]
    merged = EvidenceMerger._deduplicate_spans(spans)
    assert len(merged) == 2
    # First span covers 5 to 20
    assert merged[0]["start"] == 5
    assert merged[0]["end"] == 20
    assert "RULE-1" in merged[0]["rule_id"]
    assert "RULE-2" in merged[0]["rule_id"]
    # Second span is intact
    assert merged[1]["start"] == 30
    assert merged[1]["end"] == 35


def test_evidence_merger_conflicting_signals():
    """Verify conflict detection when ML is confident but rules are silent."""
    merger = EvidenceMerger()
    ml_high = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.92,
        predicted_class=1,
    )
    rule_none = RuleDetectionResult(
        match_count=0,
        matched_rule_ids=[],
        highest_severity=None,
        max_confidence=0.0,
        rule_score=0.0,
        independent_categories=[],
        matches=[],
    )

    ev = merger.merge(ml_high, rule_none)
    assert len(ev.conflicting_signals) >= 1
    assert "no deterministic signature matched" in ev.conflicting_signals[0].lower()


def test_evidence_merger_conflicting_signals_rule_high_ml_low():
    """Verify conflict detection when Rule is CRITICAL/HIGH but ML is near zero."""
    merger = EvidenceMerger()
    ml_low = MLDetectionResult(
        model_id="EXP-06-SVM-C1.0",
        model_version="1.0.0",
        malicious_probability=0.02,
        predicted_class=0,
    )
    rule_high = RuleDetectionResult(
        match_count=1,
        matched_rule_ids=["RULE-SQLI-002"],
        highest_severity="CRITICAL",
        max_confidence=0.95,
        rule_score=95.0,
        independent_categories=["union"],
        matches=[
            {
                "rule_id": "RULE-SQLI-002",
                "rule_name": "UNION-based Injection",
                "severity": "CRITICAL",
                "confidence": 0.95,
                "matched_text": "UNION SELECT",
                "start_offset": 0,
                "end_offset": 12,
            }
        ],
    )

    ev = merger.merge(ml_low, rule_high)
    assert len(ev.conflicting_signals) >= 1
    assert any("low" in s.lower() for s in ev.conflicting_signals)
