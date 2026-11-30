"""Stacked Queries and Multiple Statements Detection Rules.

Detects semicolon-separated SQL statements chained to execute arbitrary DDL or DML
commands (e.g. ; DROP TABLE, ; DELETE FROM, ; EXEC xp_cmdshell) outside string literals.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class StackedQueriesRule(BaseRule):
    """Detects suspicious statement chaining and stacked SQL patterns.
    
    Identifies semicolons followed by DDL or DML commands outside string literals,
    which can execute multiple commands in environments that permit stacked queries.
    """

    rule_id = "RULE-SQLI-004"
    rule_name = "Stacked Query Statement Chaining"
    category = RuleCategory.STACKED_QUERY
    severity = Severity.CRITICAL
    confidence = 0.92
    description = (
        "Detects multiple SQL statements separated by semicolons followed by destructive "
        "or administrative keywords (e.g., ; DROP, ; DELETE, ; EXEC)."
    )
    dbms_scope = ["ANY"]

    # Command keywords that are dangerous when stacked
    _STACKED_COMMANDS = re.compile(
        r"(?i);\s*(?:DROP\s+(?:TABLE|DATABASE|VIEW|INDEX)|DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\w+|TRUNCATE\s+TABLE|ALTER\s+TABLE|EXEC(?:UTE)?\s+|SHUTDOWN|CREATE\s+USER)\b"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        # Find potential matches
        for m in self._STACKED_COMMANDS.finditer(raw_text):
            match_start = m.start()
            # Verify the semicolon is NOT inside a quoted string literal
            if self._is_inside_quotes(raw_text, match_start):
                continue

            snippet = m.group(0)
            start_off = match_start
            end_off = m.end()

            match = self.create_match(
                matched_pattern="Stacked statement execution via semicolon",
                evidence_summary=f"Found stacked command sequence '{snippet}' outside string quotes.",
                start_offset=start_off,
                end_offset=end_off,
                matched_text=snippet,
                recommendation="Disable multi-statement execution in database drivers and use prepared statements.",
            )
            matches.append(match)
            return matches

        return matches

    @staticmethod
    def _is_inside_quotes(text: str, index: int) -> bool:
        """Determine if a character at index is within single or double quotes."""
        in_single = False
        in_double = False
        escaped = False

        for i, char in enumerate(text[:index]):
            if char == "\\" and not escaped:
                escaped = True
                continue
            if char == "'" and not escaped and not in_double:
                in_single = not in_single
            elif char == '"' and not escaped and not in_single:
                in_double = not in_double
            escaped = False

        return in_single or in_double
