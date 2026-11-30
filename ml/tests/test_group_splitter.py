"""Unit tests for Group Splitter and Leakage Prevention."""

import pytest
import numpy as np
import pandas as pd
from ml.src.preprocessing.group_splitter import (
    QueryTemplateFingerprinter,
    GroupAwareSplitter,
)


def test_template_fingerprinting():
    """Verifies that queries with the same exploit template produce identical hashes."""
    fingerprinter = QueryTemplateFingerprinter()

    # Two queries from same SQLMap scanner template with different constant numbers
    q1 = "AND 1096 = 1096 AND EXTRACTVALUE(7982, CONCAT(0x5c, 'a'))"
    q2 = "AND 3559 = 3559 AND EXTRACTVALUE(1234, CONCAT(0x5c, 'b'))"

    hash1 = fingerprinter.compute_fingerprint(q1)
    hash2 = fingerprinter.compute_fingerprint(q2)

    assert hash1 == hash2, "Identical template queries should map to the same group hash!"

    # Different attack structures must produce different hashes
    q3 = "1' UNION SELECT username, password FROM users --"
    hash3 = fingerprinter.compute_fingerprint(q3)
    assert hash1 != hash3, "Different exploit structures must have distinct hashes!"


def test_group_aware_split_no_leakage():
    """Verifies that group-aware splitting guarantees zero group leakage."""
    splitter = GroupAwareSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15, random_seed=42)

    # Synthetic dataframe with repeated template groups
    data = [
        {"raw_query": f"SELECT * FROM users WHERE id = {i}", "target": 0, "group": f"group_{i % 20}"}
        for i in range(200)
    ]
    df = pd.DataFrame(data)
    y = df["target"].values
    groups = df["group"].values

    splits = splitter.split(df, y, groups=groups)

    train_groups = set(groups[splits.train_idx])
    val_groups = set(groups[splits.val_idx])
    test_groups = set(groups[splits.test_idx])

    # Assert no group appears in multiple splits
    assert len(train_groups & val_groups) == 0, "Group leakage detected between train and val!"
    assert len(train_groups & test_groups) == 0, "Group leakage detected between train and test!"
    assert len(val_groups & test_groups) == 0, "Group leakage detected between val and test!"
    assert not splits.has_group_leakage
    assert not splits.has_duplicate_leakage
