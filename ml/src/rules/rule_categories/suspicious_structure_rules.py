"""Suspicious SQL Structure and Injection Context Detection Rules.

Detects structural syntax anomalies such as quote/parenthesis escape sequences
(e.g., ') AND, ") OR, )) AS alias WHERE) and nested extraction primitives (e.g. MAKE_SET, ELT).
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class QuoteParenthesisEscapeRule(BaseRule):
    """Detects quote and parenthesis breakout sequences used in SQL injection.
    
    Adversaries often inject delimiters like ') or ")) to break out of string literals
    or INSERT/WHERE value tuples before appending arbitrary SQL clauses.
    """

    rule_id = "RULE-SQLI-012"
    rule_name = "Quote and Parenthesis Breakout Structure"
    category = RuleCategory.SUSPICIOUS_STRUCTURE
    severity = Severity.HIGH
    confidence = 0.88
    description = (
        "Detects delimiter breakouts (e.g., ') AND, \") OR, )) AS alias WHERE) "
        "designed to exit enclosed SQL literals or argument lists."
    )
    dbms_scope = ["ANY"]

    # Pattern 1: Breakout of quote + closing parenthesis directly followed by SQL operator
    _BREAKOUT_OPERATOR = re.compile(
        r"(?i)['\"]?\s*\)+\s*(?:AND|OR|UNION|HAVING)\s+(?:(?:\d+|'[^']*')\s*(?:=|LIKE|<|>)|SELECT|\()"
    )
    # Pattern 2: Breakout with table alias and WHERE clause (e.g. ") AS GQLa WHERE 1199 LIKE 1199")
    _BREAKOUT_ALIAS_WHERE = re.compile(
        r"(?i)\)+\s*AS\s+[a-zA-Z0-9_]+\s+WHERE\s+\d+\s*(?:LIKE|=)\s*\d+"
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
                (self._BREAKOUT_ALIAS_WHERE, "Parenthesis escape with alias and WHERE clause injection"),
                (self._BREAKOUT_OPERATOR, "Quote/parenthesis breakout into SQL boolean operator"),
            ]:
                m = pattern.search(text)
                if m:
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)

                    match = self.create_match(
                        matched_pattern=pat_desc,
                        evidence_summary=f"Found syntax breakout pattern '{snippet}' in {source} input.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Enforce strict structural input validation and bind parameters.",
                    )
                    matches.append(match)
                    return matches

        return matches


class SuspiciousFunctionNestingRule(BaseRule):
    """Detects suspicious nested functions commonly used in blind and error exfiltration.
    
    Identifies combinations of MAKE_SET, ELT, ORD(MID()), ASCII(SUBSTRING()),
    or 2*(IF((SELECT...))) used to evaluate expressions or infer data characters.
    """

    rule_id = "RULE-SQLI-013"
    rule_name = "Suspicious Extraction Primitives and Function Nesting"
    category = RuleCategory.SUSPICIOUS_STRUCTURE
    severity = Severity.MEDIUM
    confidence = 0.82
    description = (
        "Detects suspicious function nesting (e.g., MAKE_SET, ELT, ORD(MID()), "
        "2*(IF((SELECT...)))) typical of automated blind SQL injection inference."
    )
    dbms_scope = ["ANY"]

    # Pattern 1: Nested blind extraction helper functions (MAKE_SET, ELT)
    _BLIND_EXTRACTION_HELPERS = re.compile(
        r"(?i)\b(?:MAKE_SET|ELT)\s*(?:/\*.*?\*/)?\s*\("
    )
    # Pattern 2: Byte inspection functions: ORD(MID(...)), ASCII(SUBSTRING(...))
    _BYTE_INSPECTION_FUNCS = re.compile(
        r"(?i)\b(?:ORD\s*\(\s*MID|ASCII\s*\(\s*SUBSTR(?:ING)?)\s*\("
    )
    # Pattern 3: Arithmetic conditional subquery: 2*(IF((SELECT ...)))
    _ARITHMETIC_SUBQUERY_IF = re.compile(
        r"(?i)\d+\s*\*\s*\(\s*IF\s*\(\s*\(\s*SELECT\b"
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
                (self._ARITHMETIC_SUBQUERY_IF, "Arithmetic conditional subquery evaluation (e.g. 2*(IF((SELECT...))))"),
                (self._BLIND_EXTRACTION_HELPERS, "Blind inference helper function (MAKE_SET / ELT)"),
                (self._BYTE_INSPECTION_FUNCS, "Byte-by-byte character extraction function (ORD(MID...) / ASCII(SUBSTRING...))"),
            ]:
                m = pattern.search(text)
                if m:
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)

                    match = self.create_match(
                        matched_pattern=pat_desc,
                        evidence_summary=f"Detected suspicious extraction function sequence '{snippet}' in {source} input.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Disallow execution of nested auxiliary SQL functions in user parameters.",
                    )
                    matches.append(match)
                    return matches

        return matches
