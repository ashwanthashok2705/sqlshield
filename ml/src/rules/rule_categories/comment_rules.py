"""SQL Comment Injection and Comment-Based Bypass Detection Rules.

Detects comment delimiters (-- , #, /* ... */) used to truncate backend query syntax,
as well as inline comment tricks (/**/) used to obfuscate keywords or evade WAF tokens.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class CommentInjectionRule(BaseRule):
    """Detects suspicious SQL comment injection and query truncation.
    
    Identifies trailing comment indicators (-- , #, unclosed /*) used to neutralize
    remaining query clauses (such as password checks or WHERE clauses).
    """

    rule_id = "RULE-SQLI-003"
    rule_name = "SQL Comment Termination Injection"
    category = RuleCategory.COMMENT
    severity = Severity.HIGH
    confidence = 0.85
    description = (
        "Detects suspicious usage of comment delimiters (--, #, unclosed /*) "
        "designed to truncate the remainder of a backend SQL statement."
    )
    dbms_scope = ["ANY"]

    # Trailing line comment (standard SQL '-- ' or '#' or '--word')
    _LINE_COMMENT = re.compile(
        r"(?:--(?:\s+.*|[a-zA-Z0-9_\-].*|$)|#[^\r\n]*)"
    )
    # Unclosed block comment at end of input
    _UNCLOSED_BLOCK_COMMENT = re.compile(r"/\*(?!.*?\*/).*$", re.DOTALL)

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        # Check line comment termination outside string literals
        for m in self._LINE_COMMENT.finditer(raw_text):
            if not self._is_inside_quotes(raw_text, m.start()):
                snippet = m.group(0)
                start_off = m.start()
                end_off = m.end()
                match = self.create_match(
                    matched_pattern="SQL query truncation via line comment (-- or #)",
                    evidence_summary=f"Query contains unquoted line comment delimiter: '{snippet}'.",
                    start_offset=start_off,
                    end_offset=end_off,
                    matched_text=snippet,
                    recommendation="Strip trailing comment characters and enforce parameterized queries.",
                )
                matches.append(match)
                return matches

        # Check unclosed block comment
        m_block = self._UNCLOSED_BLOCK_COMMENT.search(raw_text)
        if m_block and not self._is_inside_quotes(raw_text, m_block.start()):
            snippet = m_block.group(0)
            start_off = m_block.start()
            end_off = m_block.end()
            match = self.create_match(
                matched_pattern="Unclosed block comment delimiter (/* ...)",
                evidence_summary="Input contains an unclosed block comment attempting to absorb backend SQL.",
                start_offset=start_off,
                end_offset=end_off,
                matched_text=snippet,
                recommendation="Reject unclosed comment syntax.",
            )
            matches.append(match)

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




class InlineCommentObfuscationRule(BaseRule):
    """Detects inline comment obfuscation used to bypass token filters.
    
    Identifies patterns like '/**/(' (comment before parentheses) or keyword splitting
    like 'UN/**/ION' or 'SEL/**/ECT' commonly seen in tamper scripts.
    """

    rule_id = "RULE-SQLI-015"
    rule_name = "Inline Comment Evasion Technique"
    category = RuleCategory.COMMENT
    severity = Severity.MEDIUM
    confidence = 0.85
    description = (
        "Detects inline comment tricks (e.g. /**/(, UN/**/ION) used to evade keyword filters "
        "and bypass token-based Web Application Firewalls."
    )
    dbms_scope = ["ANY"]

    # Pattern 1: Inline comment immediately preceding a parenthesis (sqlmap commentbeforeparentheses)
    _COMMENT_BEFORE_PAREN = re.compile(r"/\*.*?\*/\s*\(")
    # Pattern 2: Keyword split with inline comment (e.g. UN/**/ION, SEL/**/ECT, OR/**/)
    _KEYWORD_SPLIT = re.compile(
        r"(?i)\b(?:UN/\*.*?\*/ION|SEL/\*.*?\*/ECT|FR/\*.*?\*/OM|WH/\*.*?\*/ERE)\b"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        m_paren = self._COMMENT_BEFORE_PAREN.search(raw_text)
        if m_paren:
            snippet = m_paren.group(0)
            start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
            matches.append(
                self.create_match(
                    matched_pattern="Inline comment preceding parenthesis (/**/()",
                    evidence_summary=f"Found comment-before-parentheses tamper pattern '{snippet}'.",
                    start_offset=start_off,
                    end_offset=end_off,
                    matched_text=snippet,
                    recommendation="Normalize comments before lexical parsing and inspect tokens.",
                )
            )
            return matches

        m_split = self._KEYWORD_SPLIT.search(raw_text)
        if m_split:
            snippet = m_split.group(0)
            start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
            matches.append(
                self.create_match(
                    matched_pattern="Keyword splitting via inline comment",
                    evidence_summary=f"Found obfuscated keyword split with inline comment '{snippet}'.",
                    start_offset=start_off,
                    end_offset=end_off,
                    matched_text=snippet,
                    recommendation="Reject inputs using inline comments to disrupt SQL keywords.",
                )
            )

        return matches
