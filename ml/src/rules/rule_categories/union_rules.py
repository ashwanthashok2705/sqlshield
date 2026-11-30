"""UNION-Based SQL Injection Detection Rules.

Detects unauthorized UNION statements (e.g. UNION SELECT, UNION ALL SELECT NULL)
used by adversaries to extract sensitive data from unintended tables.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class UnionSelectRule(BaseRule):
    """Detects suspicious UNION-based injection structures.
    
    Identifies UNION [ALL|DISTINCT] SELECT sequences, column probing
    (e.g., UNION SELECT NULL, NULL), and comment-terminated UNION structures.
    """

    rule_id = "RULE-SQLI-002"
    rule_name = "UNION SELECT Injection"
    category = RuleCategory.UNION
    severity = Severity.CRITICAL
    confidence = 0.95
    description = (
        "Detects UNION query injection structures (e.g., UNION SELECT, UNION ALL SELECT) "
        "designed to extract data from secondary database tables."
    )
    dbms_scope = ["ANY"]

    # Pattern 1: UNION [ALL|DISTINCT] SELECT
    _UNION_SELECT = re.compile(
        r"(?i)\bUNION\s+(?:ALL\s+|DISTINCT\s+)?SELECT\b"
    )

    # Pattern 2: UNION SELECT with column enumeration or NULLs
    _UNION_COLUMNS = re.compile(
        r"(?i)\bUNION\s+(?:ALL\s+|DISTINCT\s+)?SELECT\s+(?:(?:NULL|\d+|'[^']*')\s*,\s*)*(?:NULL|\d+|'[^']*')"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        # Check normalized_text first (since inline comments like UNION/**/SELECT are desugared)
        for text, source in [(normalized_text, "normalized"), (raw_text, "raw")]:
            for pattern, pat_desc in [
                (self._UNION_COLUMNS, "UNION query with column probing (e.g. UNION SELECT NULL,1)"),
                (self._UNION_SELECT, "UNION SELECT operator sequence"),
            ]:
                m = pattern.search(text)
                if m:
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)

                    match = self.create_match(
                        matched_pattern=pat_desc,
                        evidence_summary=f"Detected unauthorized UNION structure '{snippet}' in {source} input.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Reject input. Enforce strict parameter type checking and prepared statements.",
                    )
                    matches.append(match)
                    return matches

        return matches
