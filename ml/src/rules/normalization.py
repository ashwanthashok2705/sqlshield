"""Text normalization and decoding utilities for the SQLShield Rule-Based Detection Engine.

Provides safe, bounded multi-layer decoding and normalization while preserving
the raw input string for accurate evidence extraction and offset mapping.
"""

from dataclasses import dataclass
import re
import urllib.parse
from typing import Optional


@dataclass(frozen=True)
class NormalizedView:
    """Container holding raw input alongside various normalized representations.
    
    Attributes:
        raw: Untouched original input string.
        url_decoded: Text after bounded URL decoding.
        hex_unescaped: Text with printable hexadecimal literals converted.
        normalized: Full normalized representation (decoded, collapsed whitespace, un-commented).
    """
    raw: str
    url_decoded: str
    hex_unescaped: str
    normalized: str


class RuleNormalizer:
    """Deterministic normalizer for rule-based analysis.
    
    Performs bounded decoding of obfuscations (URL encoding, hex encoding,
    inline comment splitting) to ensure detection rules can see through
    evasion attempts without losing raw character offsets.
    """

    _HEX_SQL_PATTERN = re.compile(r"\b0x([0-9a-fA-F]{2,})\b")
    _INLINE_COMMENT_PATTERN = re.compile(r"/\*.*?\*/", re.DOTALL)
    _WHITESPACE_COLLAPSE = re.compile(r"\s+")

    def __init__(self, max_decode_depth: int = 3) -> None:
        self.max_decode_depth = max(1, min(max_decode_depth, 10))

    def normalize(self, text: Optional[str]) -> NormalizedView:
        """Generate normalized views of the input string.
        
        Args:
            text: Raw input text (may be empty or None).
            
        Returns:
            NormalizedView instance.
        """
        if text is None:
            text = ""
        raw = str(text)

        # 1. Bounded URL decoding
        url_decoded = self._bounded_url_decode(raw, self.max_decode_depth)

        # 2. Hex literal unescaping (e.g. 0x73656c656374 -> select)
        hex_unescaped = self._unescape_hex_literals(url_decoded)

        # 3. Structural normalization:
        # Replace inline comments (like /**/) with spaces to defeat keyword splitting,
        # collapse redundant whitespace, but preserve general structure.
        normalized = self._INLINE_COMMENT_PATTERN.sub(" ", hex_unescaped)
        normalized = self._WHITESPACE_COLLAPSE.sub(" ", normalized).strip()

        return NormalizedView(
            raw=raw,
            url_decoded=url_decoded,
            hex_unescaped=hex_unescaped,
            normalized=normalized,
        )

    def _bounded_url_decode(self, text: str, max_depth: int) -> str:
        """Decode URL percentage sequences up to a fixed depth without infinite loops."""
        current = text
        for _ in range(max_depth):
            if "%" not in current:
                break
            try:
                decoded = urllib.parse.unquote(current, errors="replace")
                if decoded == current:
                    break
                current = decoded
            except Exception:
                break
        return current

    def _unescape_hex_literals(self, text: str) -> str:
        """Convert hexadecimal literals (0x...) to ASCII if printable and meaningful."""
        def replace_hex(match: re.Match) -> str:
            hex_str = match.group(1)
            # Must be even number of hex digits to represent byte string
            if len(hex_str) % 2 != 0:
                return match.group(0)
            try:
                raw_bytes = bytes.fromhex(hex_str)
                # Decode as ASCII/UTF-8 if all characters are printable ASCII
                decoded_str = raw_bytes.decode("ascii", errors="strict")
                if all(c.isprintable() or c.isspace() for c in decoded_str):
                    return f" {decoded_str} "
            except Exception:
                pass
            return match.group(0)

        try:
            return self._HEX_SQL_PATTERN.sub(replace_hex, text)
        except Exception:
            return text
