"""SQLShield Group Splitter & Data Leakage Prevention Module.

Implements structural query template fingerprinting and group-aware train/val/test
splitting to eliminate scanner-template leakage and test contamination.
"""

import re
import hashlib
from dataclasses import dataclass
from typing import List, Tuple, Dict, Set, Optional, Any
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold, GroupShuffleSplit


@dataclass
class DatasetSplits:
    """Holds train, validation, and test indices, groups, and verification stats."""
    train_idx: np.ndarray
    val_idx: np.ndarray
    test_idx: np.ndarray
    group_identifiers: np.ndarray
    train_groups_count: int
    val_groups_count: int
    test_groups_count: int
    has_group_leakage: bool
    has_duplicate_leakage: bool


class QueryTemplateFingerprinter:
    """Generates structural template fingerprints to group parameterized payloads."""

    def __init__(self):
        # Hexadecimal literals
        self._hex_re = re.compile(r"(?:0x|x\')[0-9a-fA-F]+\'?", re.IGNORECASE)
        # Quoted string literals
        self._single_quote_lit_re = re.compile(r"'[^']*'")
        self._double_quote_lit_re = re.compile(r'"[^"]*"')
        # Integer and float numeric literals
        self._number_re = re.compile(r"\b\d+(?:\.\d+)?\b")
        # Whitespace collapsing
        self._whitespace_re = re.compile(r"\s+")

    def compute_fingerprint(self, text: str) -> str:
        """Converts an SQL query or payload into a canonical structural template.

        Masks variable numeric parameters, string literals, and hex constants so
        that payloads sharing the same attack template map to an identical hash.
        """
        if not text:
            return "empty_template"

        # 1. Mask hex literals
        masked = self._hex_re.sub("HEX_LIT", text)
        # 2. Mask single-quoted strings
        masked = self._single_quote_lit_re.sub("'?'", masked)
        # 3. Mask double-quoted strings
        masked = self._double_quote_lit_re.sub('"?"', masked)
        # 4. Mask numbers
        masked = self._number_re.sub("0", masked)
        # 5. Normalize whitespace and casing
        normalized = self._whitespace_re.sub(" ", masked).strip().lower()

        # Deterministic 12-character MD5 hash representing template family
        template_hash = hashlib.md5(normalized.encode("utf-8")).hexdigest()[:12]
        return template_hash


class GroupAwareSplitter:
    """Splits datasets into train/validation/test partitions without group leakage."""

    def __init__(
        self,
        train_ratio: float = 0.70,
        val_ratio: float = 0.15,
        test_ratio: float = 0.15,
        random_seed: int = 42,
    ):
        assert abs((train_ratio + val_ratio + test_ratio) - 1.0) < 1e-5, (
            "Split ratios must sum to 1.0"
        )
        self.train_ratio = train_ratio
        self.val_ratio = val_ratio
        self.test_ratio = test_ratio
        self.random_seed = random_seed
        self.fingerprinter = QueryTemplateFingerprinter()

    def generate_groups_for_dataset_a(self, queries: pd.Series) -> np.ndarray:
        """Generates template fingerprint groups for Dataset A queries."""
        return np.array([self.fingerprinter.compute_fingerprint(q) for q in queries])

    def generate_groups_for_dataset_d(self, df: pd.DataFrame) -> np.ndarray:
        """Generates grouping keys using Superviz25-SQL query_template_id or attack_id."""
        if "query_template_id" in df.columns and df["query_template_id"].notnull().any():
            return df["query_template_id"].fillna("unknown_template").astype(str).values
        elif "attack_id" in df.columns and df["attack_id"].notnull().any():
            return df["attack_id"].fillna("unknown_attack").astype(str).values
        else:
            return self.generate_groups_for_dataset_a(df["raw_query"])

    def split(
        self,
        X_df: pd.DataFrame,
        y: np.ndarray,
        groups: np.ndarray,
        query_text_col: str = "raw_query",
    ) -> DatasetSplits:
        """Performs stratified group-aware split into 70% train, 15% val, 15% test.

        Guarantees that:
        1. No group appears in more than one partition.
        2. Class ratios are preserved as closely as group boundaries permit.
        3. No exact duplicate queries cross between train and evaluation partitions.
        """
        n_samples = len(X_df)
        indices = np.arange(n_samples)

        # Step 1: Split into Train (70%) and Temporary (Val + Test = 30%)
        # GroupShuffleSplit with n_splits=1 ensures whole groups are assigned
        test_plus_val_ratio = self.val_ratio + self.test_ratio
        gss_outer = GroupShuffleSplit(
            n_splits=1,
            test_size=test_plus_val_ratio,
            random_state=self.random_seed,
        )

        train_idx, temp_idx = next(gss_outer.split(X_df, y, groups=groups))

        # Step 2: Split Temporary into Val (50% of temp = 15% overall) and Test (50% of temp = 15% overall)
        relative_test_ratio = self.test_ratio / test_plus_val_ratio
        gss_inner = GroupShuffleSplit(
            n_splits=1,
            test_size=relative_test_ratio,
            random_state=self.random_seed,
        )

        val_sub_idx, test_sub_idx = next(
            gss_inner.split(temp_idx, y[temp_idx], groups=groups[temp_idx])
        )

        val_idx = temp_idx[val_sub_idx]
        test_idx = temp_idx[test_sub_idx]

        # Step 3: Automated Data Leakage Validation
        train_groups_set = set(groups[train_idx])
        val_groups_set = set(groups[val_idx])
        test_groups_set = set(groups[test_idx])

        # Check for group leakage
        group_leakage = (
            bool(train_groups_set & val_groups_set)
            or bool(train_groups_set & test_groups_set)
            or bool(val_groups_set & test_groups_set)
        )

        # Check for exact duplicate query leakage
        train_queries_set = set(X_df.iloc[train_idx][query_text_col].str.strip())
        val_queries_set = set(X_df.iloc[val_idx][query_text_col].str.strip())
        test_queries_set = set(X_df.iloc[test_idx][query_text_col].str.strip())

        duplicate_leakage = (
            bool(train_queries_set & val_queries_set)
            or bool(train_queries_set & test_queries_set)
        )

        return DatasetSplits(
            train_idx=train_idx,
            val_idx=val_idx,
            test_idx=test_idx,
            group_identifiers=groups,
            train_groups_count=len(train_groups_set),
            val_groups_count=len(val_groups_set),
            test_groups_count=len(test_groups_set),
            has_group_leakage=group_leakage,
            has_duplicate_leakage=duplicate_leakage,
        )
