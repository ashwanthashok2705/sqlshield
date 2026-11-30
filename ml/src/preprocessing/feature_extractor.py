"""SQLShield Numerical and Structural Feature Extractor Module.

Extracts general text statistics, SQL keyword occurrences, structural delimiter counts,
entropy measures, and obfuscation indicators into scikit-learn compatible feature arrays.
"""

import math
import re
from collections import Counter
from typing import List, Dict, Any, Union, Optional
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin


class SQLFeatureExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn compatible transformer extracting domain-specific SQL features."""

    # SQL keywords to inspect with word boundary checks
    SQL_KEYWORDS = [
        "select", "union", "where", "insert", "update", "delete",
        "drop", "or", "and", "sleep", "benchmark", "order by",
        "group by", "exec", "from", "create", "alter", "declare",
        "cast", "convert", "schema", "database", "table"
    ]

    # Pre-compiled regular expressions for speed
    _URL_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
    _HEX_ENC_RE = re.compile(r"(?:0x|x\')[0-9a-fA-F]{2,}", re.IGNORECASE)
    _INLINE_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
    _COMMENT_MARKER_RE = re.compile(r"--|#|/\*")
    _LOGICAL_OPS_RE = re.compile(r"\b(?:and|or|not|xor)\b|&&|\|\|", re.IGNORECASE)
    _COMPARISON_OPS_RE = re.compile(r"!=|<>|<=|>=|==|=|<|>|\b(?:like|ilike|between|in)\b", re.IGNORECASE)

    def __init__(self, return_sparse: bool = False):
        self.return_sparse = return_sparse
        self._compiled_kw_res = {
            kw: re.compile(r"\b" + re.escape(kw) + r"\b", re.IGNORECASE)
            for kw in self.SQL_KEYWORDS
        }
        self.feature_names_: List[str] = self._generate_feature_names()

    def _generate_feature_names(self) -> List[str]:
        names = [
            # 1. General text characteristics
            "char_length",
            "word_count",
            "avg_token_length",
            "uppercase_count",
            "lowercase_count",
            "digit_count",
            "special_char_count",
            "uppercase_ratio",
            "digit_ratio",
            "special_char_ratio",
            "shannon_entropy",
            # 2. SQL keyword aggregate & individual metrics
            "sql_keyword_count",
            "keyword_density",
        ]
        for kw in self.SQL_KEYWORDS:
            clean_kw = kw.replace(" ", "_")
            names.append(f"kw_{clean_kw}_count")

        # 3. Structural delimiters & operators
        names.extend([
            "count_single_quote",
            "count_double_quote",
            "count_parentheses",
            "count_semicolon",
            "count_equals",
            "count_comment_markers",
            "count_logical_operators",
            "count_comparison_operators",
            "quote_parity",
            "parentheses_balance",
            # 4. Obfuscation indicators
            "has_url_encoding",
            "has_hex_encoding",
            "has_consecutive_spaces",
            "has_inline_comment",
            "has_null_byte",
            "case_variation_entropy",
        ])
        return names

    @staticmethod
    def calculate_shannon_entropy(text: str) -> float:
        """Calculates Shannon entropy of character frequencies in the text."""
        if not text:
            return 0.0
        length = len(text)
        counts = Counter(text)
        entropy = 0.0
        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)
        return float(entropy)

    def extract_features_single(
        self, text: str, original_text: Optional[str] = None
    ) -> List[float]:
        """Extracts numerical and structural features from a single text string."""
        if not text and not original_text:
            return [0.0] * len(self.feature_names_)

        char_len = len(text)
        words = text.split()
        word_cnt = len(words)
        avg_token_len = (sum(len(w) for w in words) / word_cnt) if word_cnt > 0 else 0.0

        upper_cnt = sum(1 for c in text if c.isupper())
        lower_cnt = sum(1 for c in text if c.islower())
        digit_cnt = sum(1 for c in text if c.isdigit())
        special_cnt = sum(1 for c in text if not c.isalnum() and not c.isspace())

        upper_ratio = upper_cnt / char_len if char_len > 0 else 0.0
        digit_ratio = digit_cnt / char_len if char_len > 0 else 0.0
        special_ratio = special_cnt / char_len if char_len > 0 else 0.0
        entropy = self.calculate_shannon_entropy(text)

        # SQL keywords
        kw_counts = {}
        total_kw_hits = 0
        for kw, pat in self._compiled_kw_res.items():
            hits = len(pat.findall(text))
            kw_counts[kw] = hits
            total_kw_hits += hits

        kw_density = total_kw_hits / max(1, word_cnt)

        # Delimiters and operators
        single_quote_cnt = text.count("'")
        double_quote_cnt = text.count('"')
        open_paren_cnt = text.count("(")
        close_paren_cnt = text.count(")")
        total_paren_cnt = open_paren_cnt + close_paren_cnt
        semicolon_cnt = text.count(";")
        equals_cnt = text.count("=")

        comment_marker_cnt = len(self._COMMENT_MARKER_RE.findall(text))
        logical_ops_cnt = len(self._LOGICAL_OPS_RE.findall(text))
        comp_ops_cnt = len(self._COMPARISON_OPS_RE.findall(text))

        quote_parity = float(single_quote_cnt % 2 != 0)
        paren_balance = float(open_paren_cnt - close_paren_cnt)

        # Obfuscation indicators: check original representation so normalization does not erase them
        orig = original_text if original_text is not None else text
        has_url_enc = float(bool(self._URL_ENC_RE.search(orig)) or bool(self._URL_ENC_RE.search(text)))
        has_hex_enc = float(bool(self._HEX_ENC_RE.search(orig)) or bool(self._HEX_ENC_RE.search(text)))
        has_consec_spaces = float("  " in orig or "  " in text)
        has_inline_comment = float(bool(self._INLINE_COMMENT_RE.search(orig)) or bool(self._INLINE_COMMENT_RE.search(text)))
        has_null_byte = float("%00" in orig or "\x00" in orig or "%00" in text or "\x00" in text)

        # Case variation entropy: measures mixture of upper and lower characters
        alpha_cnt = upper_cnt + lower_cnt
        if alpha_cnt > 0:
            p_upper = upper_cnt / alpha_cnt
            p_lower = lower_cnt / alpha_cnt
            case_entropy = 0.0
            if p_upper > 0:
                case_entropy -= p_upper * math.log2(p_upper)
            if p_lower > 0:
                case_entropy -= p_lower * math.log2(p_lower)
        else:
            case_entropy = 0.0

        # Assemble feature vector
        vector = [
            float(char_len),
            float(word_cnt),
            float(avg_token_len),
            float(upper_cnt),
            float(lower_cnt),
            float(digit_cnt),
            float(special_cnt),
            float(upper_ratio),
            float(digit_ratio),
            float(special_ratio),
            float(entropy),
            float(total_kw_hits),
            float(kw_density),
        ]

        for kw in self.SQL_KEYWORDS:
            vector.append(float(kw_counts[kw]))

        vector.extend([
            float(single_quote_cnt),
            float(double_quote_cnt),
            float(total_paren_cnt),
            float(semicolon_cnt),
            float(equals_cnt),
            float(comment_marker_cnt),
            float(logical_ops_cnt),
            float(comp_ops_cnt),
            quote_parity,
            paren_balance,
            has_url_enc,
            has_hex_enc,
            has_consec_spaces,
            has_inline_comment,
            has_null_byte,
            float(case_entropy),
        ])

        return vector

    def fit(self, X, y=None):
        return self

    def transform(
        self, X, original_X: Optional[Union[List[str], pd.Series, np.ndarray]] = None
    ) -> Union[np.ndarray, sparse.csr_matrix]:
        """Extracts features for a collection of text inputs."""
        if isinstance(X, pd.Series):
            iterable = X.tolist()
        elif isinstance(X, np.ndarray):
            iterable = X.flatten().tolist()
        elif isinstance(X, list):
            iterable = X
        else:
            iterable = list(X)

        if original_X is not None:
            if isinstance(original_X, pd.Series):
                orig_iterable = original_X.tolist()
            elif isinstance(original_X, np.ndarray):
                orig_iterable = original_X.flatten().tolist()
            elif isinstance(original_X, list):
                orig_iterable = original_X
            else:
                orig_iterable = list(original_X)

            feature_matrix = np.array(
                [
                    self.extract_features_single(str(item), original_text=str(orig_item))
                    for item, orig_item in zip(iterable, orig_iterable)
                ],
                dtype=np.float32,
            )
        else:
            feature_matrix = np.array(
                [self.extract_features_single(str(item)) for item in iterable],
                dtype=np.float32,
            )

        if self.return_sparse:
            return sparse.csr_matrix(feature_matrix)
        return feature_matrix

    def get_feature_names_out(self, input_features=None) -> List[str]:
        return list(self.feature_names_)
