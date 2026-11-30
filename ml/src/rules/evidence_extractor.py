"""Evidence extraction and sanitization utilities for rule matches.

Extracts character spans, redacts sensitive payload fragments, handles
safe snippet formatting, and links detection evidence to raw inputs.
"""

import re
from typing import Optional, Tuple


class EvidenceExtractor:
    """Helper utilities for safely extracting and formatting rule detection evidence."""

    _SENSITIVE_PATTERNS = [
        re.compile(r"(?i)(password|passwd|pwd|secret|token|api_?key)\s*[:=]\s*['\"]?([^\s'\";,&]+)"),
        re.compile(r"(?i)(bearer\s+)([a-zA-Z0-9_\-\.]{15,})"),
    ]

    @staticmethod
    def locate_span(
        needle: str,
        haystack: str,
        case_sensitive: bool = False,
    ) -> Tuple[Optional[int], Optional[int]]:
        """Find start and end character offsets of needle in haystack.
        
        Args:
            needle: Substring or token to locate.
            haystack: Text string to search within.
            case_sensitive: Whether match should be case sensitive.
            
        Returns:
            Tuple of (start_offset, end_offset) or (None, None) if not found.
        """
        if not needle or not haystack:
            return None, None

        if case_sensitive:
            idx = haystack.find(needle)
        else:
            idx = haystack.lower().find(needle.lower())

        if idx != -1:
            return idx, idx + len(needle)
        return None, None

    @classmethod
    def sanitize_snippet(
        cls,
        text: str,
        max_length: int = 120,
        redact_sensitive: bool = True,
    ) -> str:
        """Sanitize and truncate matched text for safe reporting and logging.
        
        Args:
            text: Raw matched text snippet.
            max_length: Maximum allowed snippet length before truncation.
            redact_sensitive: Whether to mask passwords and tokens.
            
        Returns:
            Sanitized, truncated string.
        """
        if not text:
            return ""

        snippet = text
        if redact_sensitive:
            for pattern in cls._SENSITIVE_PATTERNS:
                snippet = pattern.sub(r"\1=***REDACTED***", snippet)

        # Collapse excessive interior whitespace
        snippet = re.sub(r"\s+", " ", snippet).strip()

        if len(snippet) > max_length:
            half = (max_length - 5) // 2
            snippet = f"{snippet[:half]} ... {snippet[-half:]}"

        return snippet

    @classmethod
    def extract_context_window(
        cls,
        raw_text: str,
        start_offset: int,
        end_offset: int,
        window_size: int = 20,
    ) -> str:
        """Extract a small context window around the matched offset in raw text."""
        if not raw_text or start_offset is None or end_offset is None:
            return ""

        safe_start = max(0, start_offset - window_size)
        safe_end = min(len(raw_text), end_offset + window_size)

        prefix = "..." if safe_start > 0 else ""
        suffix = "..." if safe_end < len(raw_text) else ""

        snippet = raw_text[safe_start:safe_end]
        return f"{prefix}{snippet}{suffix}"
