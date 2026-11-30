"""SQLShield Text Normalization Module.

Provides bounded URL percent-decoding, selective hexadecimal literal unescaping,
whitespace normalization, and SQL structural operator preservation.
"""

import re
import urllib.parse
from dataclasses import dataclass
from typing import List, Union, Optional
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin


@dataclass
class NormalizedResult:
    """Stores multiple representations of a normalized query."""
    original_input: str
    decoded_input: str
    normalized_input: str
    was_url_decoded: bool
    was_hex_decoded: bool


class TextNormalizer:
    """Deterministic, bounded text normalizer for SQL queries and payloads."""

    def __init__(
        self,
        max_url_decode_depth: int = 3,
        decode_hex: bool = True,
        normalize_whitespace: bool = True,
    ):
        self.max_url_decode_depth = max_url_decode_depth
        self.decode_hex = decode_hex
        self.normalize_whitespace = normalize_whitespace

        # Pattern for hexadecimal literals: 0x61646d696e or x'61646d696e'
        self._hex_pattern = re.compile(
            r"(?:0x|x\')([0-9a-fA-F]{2,})\'?", re.IGNORECASE
        )
        # Pattern for URL percent encoding: %27, %20, etc.
        self._url_pattern = re.compile(r"%[0-9a-fA-F]{2}")

    def bounded_url_decode(self, text: str) -> tuple[str, bool]:
        """Performs bounded recursive URL decoding up to max depth.

        Prevents exponential decoding bombs while handling common double-encoding
        tactics (e.g., %2527 -> %27 -> ').
        """
        if not text:
            return "", False

        current = text
        decoded = False
        depth = 0

        while depth < self.max_url_decode_depth:
            # Check if text contains percent-encoded bytes
            if not self._url_pattern.search(current):
                break
            try:
                new_text = urllib.parse.unquote(current)
                if new_text == current:
                    break
                current = new_text
                decoded = True
                depth += 1
            except Exception:
                break

        return current, decoded

    def decode_hex_literals(self, text: str) -> tuple[str, bool]:
        """Selectively unescapes printable hexadecimal byte strings.

        Converts representations like '0x7171706a71' into 'qqpjq' when all
        decoded bytes are printable ASCII characters (ord 32 to 126).
        Non-printable or malformed hex is preserved untouched.
        """
        if not text or not self.decode_hex:
            return text, False

        hex_detected = False

        def _replace_hex(match: re.Match) -> str:
            nonlocal hex_detected
            hex_str = match.group(1)
            # Must have even length for byte representation
            if len(hex_str) % 2 != 0:
                return match.group(0)
            try:
                raw_bytes = bytes.fromhex(hex_str)
                # Ensure all bytes are printable ASCII or common whitespace
                if all(32 <= b <= 126 or b in (9, 10, 13) for b in raw_bytes):
                    decoded_str = raw_bytes.decode("ascii", errors="ignore")
                    hex_detected = True
                    return decoded_str
                return match.group(0)
            except Exception:
                return match.group(0)

        result = self._hex_pattern.sub(_replace_hex, text)
        return result, hex_detected

    def normalize(self, text: Union[str, float, None]) -> NormalizedResult:
        """Applies normalization pipeline to a single input string.

        Preserves all SQL operators and quotes while standardizing whitespace
        and decoding encoded evasion variants.
        """
        if text is None or (isinstance(text, float) and np.isnan(text)):
            return NormalizedResult(
                original_input="",
                decoded_input="",
                normalized_input="",
                was_url_decoded=False,
                was_hex_decoded=False,
            )

        orig = str(text)

        # Step 1: Bounded URL decoding
        decoded_url, was_url = self.bounded_url_decode(orig)

        # Step 2: Safe hexadecimal decoding
        decoded_hex, was_hex = self.decode_hex_literals(decoded_url)

        # Step 3: Whitespace normalization
        # Collapses tabs/repeated spaces into a single space, strips edges
        if self.normalize_whitespace:
            cleaned = re.sub(r"[\r\n\t]+", " ", decoded_hex)
            cleaned = re.sub(r"[ ]{2,}", " ", cleaned).strip()
        else:
            cleaned = decoded_hex.strip()

        return NormalizedResult(
            original_input=orig,
            decoded_input=decoded_hex,
            normalized_input=cleaned,
            was_url_decoded=was_url,
            was_hex_decoded=was_hex,
        )


class TextNormalizerTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn compatible transformer for batch text normalization."""

    def __init__(
        self,
        max_url_decode_depth: int = 3,
        decode_hex: bool = True,
        normalize_whitespace: bool = True,
    ):
        self.max_url_decode_depth = max_url_decode_depth
        self.decode_hex = decode_hex
        self.normalize_whitespace = normalize_whitespace
        self.normalizer_ = TextNormalizer(
            max_url_decode_depth=self.max_url_decode_depth,
            decode_hex=self.decode_hex,
            normalize_whitespace=self.normalize_whitespace,
        )

    def fit(self, X, y=None):
        return self

    def transform(self, X) -> List[str]:
        """Transforms an array-like collection of texts into normalized strings."""
        if isinstance(X, pd.Series):
            iterable = X.tolist()
        elif isinstance(X, np.ndarray):
            iterable = X.flatten().tolist()
        elif isinstance(X, list):
            iterable = X
        else:
            iterable = list(X)

        return [self.normalizer_.normalize(item).normalized_input for item in iterable]
