"""Error-Based SQL Injection Detection Rules.

Detects database functions and expressions (EXTRACTVALUE, UPDATEXML, EXP(~(SELECT)),
CONVERT with subqueries) specifically invoked to induce database runtime errors containing
exfiltrated data fragments in the error message.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class ErrorBasedRule(BaseRule):
    """Detects error-based extraction primitives across MySQL, PostgreSQL, MSSQL, Oracle.
    
    Identifies XML parsing functions, mathematical overflow exploits, and intentional
    type conversion errors containing embedded subqueries.
    """

    rule_id = "RULE-SQLI-006"
    rule_name = "Error-Based SQL Injection Primitives"
    category = RuleCategory.ERROR_BASED
    severity = Severity.HIGH
    confidence = 0.90
    description = (
        "Detects database functions (e.g., EXTRACTVALUE, UPDATEXML, EXP(~(SELECT...))) "
        "and subquery casting deliberately invoked to trigger informative error messages."
    )
    dbms_scope = ["ANY"]

    # XML error extraction in MySQL: EXTRACTVALUE(1, CONCAT(...))
    _EXTRACTVALUE_XML = re.compile(
        r"(?i)\bEXTRACTVALUE\s*\(\s*[^,]+,\s*(?:CONCAT|0x|\$|['\"])"
    )
    # UPDATEXML error extraction in MySQL: UPDATEXML(1, CONCAT(...), 1)
    _UPDATEXML = re.compile(
        r"(?i)\bUPDATEXML\s*\(\s*[^,]+,\s*(?:CONCAT|0x|\$|['\"])"
    )
    # Math overflow error: EXP(~(SELECT ...))
    _EXP_OVERFLOW = re.compile(
        r"(?i)\bEXP\s*\(\s*~\s*\(\s*SELECT\b"
    )
    # MySQL GTID error: GTID_SUBSET(CONCAT(...), 1)
    _GTID_SUBSET = re.compile(
        r"(?i)\bGTID_SUBSET\s*\(\s*(?:CONCAT|0x|['\"])"
    )
    # Intentional cast/convert error: CONVERT(int, (SELECT ...))
    _CONVERT_CAST_SUBQUERY = re.compile(
        r"(?i)\b(?:CONVERT\s*\(\s*\w+\s*,\s*\(|\bCAST\s*\(\s*\(\s*SELECT\b)"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        for text, source in [(normalized_text, "normalized"), (raw_text, "raw")]:
            for pattern, pat_desc in [
                (self._EXTRACTVALUE_XML, "MySQL EXTRACTVALUE XML XPath error exfiltration"),
                (self._UPDATEXML, "MySQL UPDATEXML XPath error exfiltration"),
                (self._EXP_OVERFLOW, "EXP mathematical overflow error exfiltration"),
                (self._GTID_SUBSET, "MySQL GTID_SUBSET error exfiltration"),
                (self._CONVERT_CAST_SUBQUERY, "Type conversion error exfiltration with subquery"),
            ]:
                m = pattern.search(text)
                if m:
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)

                    match = self.create_match(
                        matched_pattern=pat_desc,
                        evidence_summary=f"Detected error-based extraction primitive '{snippet}' in {source} input.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Disable detailed database error messages and bind parameters securely.",
                    )
                    matches.append(match)
                    return matches

        return matches
