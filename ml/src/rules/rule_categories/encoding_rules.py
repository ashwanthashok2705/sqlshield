"""Encoded and Obfuscated SQL Injection Detection Rules.

Detects obfuscation techniques (Hex literals, URL encoding of SQL operators,
and CHAR/CHR byte concatenation) used to evade traditional pattern and keyword filters.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class EncodingObfuscationRule(BaseRule):
    """Detects encoding and obfuscation techniques used in SQL injection payloads.
    
    Identifies hexadecimal literals used in SQL expressions (e.g. 0x7162787871),
    URL-encoded SQL delimiters (%27, %2D%2D, %23), and CHAR() concatenation chains.
    """

    rule_id = "RULE-SQLI-007"
    rule_name = "Encoded and Obfuscated SQL Payload"
    category = RuleCategory.ENCODING
    severity = Severity.MEDIUM
    confidence = 0.85
    description = (
        "Detects obfuscated SQL tokens including hexadecimal string literals in SQL context, "
        "URL-encoded quotes/comments, and dynamic CHAR()/CHR() concatenation chains."
    )
    dbms_scope = ["ANY"]

    # Hex literals in SQL context (e.g. CONCAT(0x7162..., ...), or = 0x61646d696e)
    _HEX_SQL_CONTEXT = re.compile(
        r"(?i)(?:CONCAT\s*\([^)]*0x[0-9a-fA-F]{4,}|(?:\bLIKE\b|[=<>])\s*0x[0-9a-fA-F]{4,}\b)"
    )
    # URL encoded SQL operators in raw text (%27 = ', %23 = #, %2D%2D = --)
    _URL_ENCODED_SQL_OPERATORS = re.compile(
        r"(?i)(?:%27|%22|%23|%2D%2D|%20UNION%20|%20SELECT%20)"
    )
    # Dynamic character generation chains: CHAR(115)+CHAR(101)... or CHR(115)||CHR(101)
    _CHAR_CONCAT_CHAIN = re.compile(
        r"(?i)\b(?:CHAR|CHR)\s*\(\s*\d+\s*\)\s*(?:\+|\|\||\,)\s*(?:CHAR|CHR)\s*\(\s*\d+\s*\)"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        # 1. Check for URL-encoded SQL operators in raw text
        m_url = self._URL_ENCODED_SQL_OPERATORS.search(raw_text)
        if m_url:
            snippet = m_url.group(0)
            start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
            matches.append(
                self.create_match(
                    matched_pattern="URL-encoded SQL delimiter or operator (e.g. %27, %23, %2D%2D)",
                    evidence_summary=f"Found URL-encoded SQL delimiter '{snippet}' in raw input.",
                    start_offset=start_off,
                    end_offset=end_off,
                    matched_text=snippet,
                    recommendation="Ensure input decoding precedes validation and reject anomalous percent sequences.",
                )
            )
            return matches

        # 2. Check for hex literals in SQL context
        m_hex = self._HEX_SQL_CONTEXT.search(raw_text) or self._HEX_SQL_CONTEXT.search(normalized_text)
        if m_hex:
            snippet = m_hex.group(0)
            start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
            matches.append(
                self.create_match(
                    matched_pattern="Hexadecimal string literal in SQL expression (0x...)",
                    evidence_summary=f"Found hexadecimal payload in SQL context: '{snippet}'.",
                    start_offset=start_off,
                    end_offset=end_off,
                    matched_text=snippet,
                    recommendation="Validate data types strictly and prohibit raw hex string conversions.",
                )
            )
            return matches

        # 3. Check for CHAR() concatenation chains
        m_char = self._CHAR_CONCAT_CHAIN.search(raw_text) or self._CHAR_CONCAT_CHAIN.search(normalized_text)
        if m_char:
            snippet = m_char.group(0)
            start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
            matches.append(
                self.create_match(
                    matched_pattern="Dynamic string construction via CHAR/CHR concatenation",
                    evidence_summary=f"Found character code concatenation chain '{snippet}'.",
                    start_offset=start_off,
                    end_offset=end_off,
                    matched_text=snippet,
                    recommendation="Disallow dynamic character reconstruction functions in input parameters.",
                )
            )

        return matches
