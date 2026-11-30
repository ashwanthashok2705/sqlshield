"""Tautology and Boolean-Based SQL Injection Detection Rules.

Detects Boolean tautologies (e.g. OR 1=1, OR 'a'='a', AND 2532 LIKE 2532)
used to bypass authentication, force true evaluation, or extract data via blind inference.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class BooleanTautologyRule(BaseRule):
    """Detects classic Boolean tautology injections (e.g., OR 1=1, OR 'a'='a').
    
    Identifies boolean conjunctions (OR, AND) followed by an identity comparison
    where left and right operands are identical literals, or boolean literals (TRUE).
    """

    rule_id = "RULE-SQLI-001"
    rule_name = "Boolean Tautology Injection"
    category = RuleCategory.TAUTOLOGY
    severity = Severity.HIGH
    confidence = 0.90
    description = (
        "Detects suspicious Boolean expressions and identity comparisons "
        "(e.g., OR 1=1, OR 'a'='a', OR TRUE) used to alter query logic."
    )
    dbms_scope = ["ANY"]

    # Pattern 1: (OR|AND) <num> = <num> where both numbers match
    # Pattern 2: (OR|AND) '<str>' = '<str>' where both strings match
    # Pattern 3: (OR|AND)\s+(TRUE|1\s*=\s*1|0\s*=\s*0)\b
    _NUM_TAUTOLOGY = re.compile(
        r"(?i)\b(OR|AND)\s+(['\"]?)(\d+)\2\s*=\s*\2\3\2(?:\s*(?:--|#|/\*|;|\)|$))?"
    )
    _STR_TAUTOLOGY = re.compile(
        r"(?i)\b(OR|AND)\s+(['\"])([a-zA-Z0-9_]+)\2\s*=\s*\2\3\2(?:\s*(?:--|#|/\*|;|\)|$))?"
    )
    _LITERAL_TRUE = re.compile(
        r"(?i)\b(OR)\s+(TRUE)\b(?:\s*(?:--|#|/\*|;|\)|$))?"
    )
    _ALWAYS_TRUE_HAVING_WHERE = re.compile(
        r"(?i)\b(WHERE|HAVING)\s+1\s*=\s*1\s*(?:--|#|/\*|$)"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        # Check in both raw_text and normalized_text
        for text, source in [(raw_text, "raw"), (normalized_text, "normalized")]:
            for pattern, pat_desc in [
                (self._NUM_TAUTOLOGY, "Numeric identity comparison (e.g. OR 1=1)"),
                (self._STR_TAUTOLOGY, "String identity comparison (e.g. OR 'a'='a')"),
                (self._LITERAL_TRUE, "Boolean literal truth injection (e.g. OR TRUE)"),
                (self._ALWAYS_TRUE_HAVING_WHERE, "Always-true clause with comment termination"),
            ]:
                for m in pattern.finditer(text):
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)

                    match = self.create_match(
                        matched_pattern=pat_desc,
                        evidence_summary=f"Found tautology pattern '{snippet}' in {source} input.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Sanitize input and enforce parameterized query binding.",
                    )
                    matches.append(match)
                    # Limit duplicate detections from same rule
                    return matches

        return matches


class LikeTautologyRule(BaseRule):
    """Detects LIKE-based Boolean tautology injections (e.g. AND 2532 LIKE 2532).
    
    Commonly produced by automated tools (e.g., sqlmap equaltolike tamper) to bypass
    WAFs that block '=' signs while testing for Boolean-based blind injection.
    """

    rule_id = "RULE-SQLI-014"
    rule_name = "LIKE Operator Tautology Injection"
    category = RuleCategory.TAUTOLOGY
    severity = Severity.HIGH
    confidence = 0.90
    description = (
        "Detects tautological expressions using the LIKE operator instead of '=' "
        "(e.g., AND 2532 LIKE 2532, OR 'xyz' LIKE 'xyz')."
    )
    dbms_scope = ["ANY"]

    _NUM_LIKE = re.compile(
        r"(?i)\b(AND|OR)\s+(['\"]?)(\d+)\2\s+LIKE\s+\2\3\2(?:\s*(?:--|#|/\*|;|\)|$))?"
    )
    _STR_LIKE = re.compile(
        r"(?i)\b(AND|OR)\s+(['\"])([a-zA-Z0-9_]+)\2\s+LIKE\s+\2\3\2(?:\s*(?:--|#|/\*|;|\)|$))?"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        for text, source in [(raw_text, "raw"), (normalized_text, "normalized")]:
            for pattern, pat_desc in [
                (self._NUM_LIKE, "Numeric LIKE tautology (e.g. AND 2532 LIKE 2532)"),
                (self._STR_LIKE, "String LIKE tautology (e.g. AND 'abc' LIKE 'abc')"),
            ]:
                for m in pattern.finditer(text):
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)

                    match = self.create_match(
                        matched_pattern=pat_desc,
                        evidence_summary=f"Found LIKE-based tautology '{snippet}' in {source} input.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Reject expressions attempting boolean inference bypass with LIKE.",
                    )
                    matches.append(match)
                    return matches

        return matches
