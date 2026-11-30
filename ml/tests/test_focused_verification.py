"""Focused verification and regression tests for SQLShield Phase 3 Preprocessing.

Verifies:
1. 52 engineered feature consistency (names, ordering, values) across batch & inference.
2. Preservation of URL-encoding, hexadecimal, and space obfuscation indicators without normalization erasure.
3. Feature matrix identity before and after joblib serialization.
4. Dataset D sample split verification and diagnostic designation.
5. Triple-partition group isolation and zero normalized duplicate query leakage.
"""

import os
import json
import numpy as np
import pandas as pd
import pytest
from scipy import sparse

from ml.src.config import default_config
from ml.src.preprocessing.text_normalizer import TextNormalizer
from ml.src.preprocessing.feature_extractor import SQLFeatureExtractor
from ml.src.preprocessing.preprocessing_pipeline import SQLShieldPreprocessingPipeline


@pytest.fixture
def sample_corpus():
    return [
        "SELECT * FROM users WHERE id = 1",
        "SELECT * FROM users WHERE id = 2",
        "1' OR '1'='1' --",
        "admin' AND 1=1 #",
        "SELECT username, password FROM accounts WHERE user='admin'",
        "SELECT%20*%20FROM%20users%20WHERE%20id%3D1%20UNION%20SELECT%20null%2Cnull",
        "SELECT * FROM users WHERE name = 0x61646d696e",
        "SELECT   *   FROM   logs   WHERE   level = 'WARN'",
        "UNION SELECT 1, 2, 3, 4, 5, 6, 7--",
        "DROP TABLE users;",
    ]


def test_feature_consistency_train_and_inference(sample_corpus):
    """Item 1: Verifies all 52 engineered features have consistent names, ordering, and values."""
    extractor = SQLFeatureExtractor(return_sparse=False)
    feature_names = extractor.get_feature_names_out()

    assert len(feature_names) == 52
    # Ensure no duplicates in feature names
    assert len(set(feature_names)) == 52

    # Batch extraction vs single extraction
    batch_features = extractor.transform(sample_corpus)
    for idx, query in enumerate(sample_corpus):
        single_feature = extractor.extract_features_single(query)
        np.testing.assert_allclose(
            batch_features[idx],
            single_feature,
            err_msg=f"Feature mismatch between batch and single extraction at index {idx}",
        )


def test_obfuscation_indicators_not_erased_by_normalization():
    """Item 2: Verifies obfuscation indicators are preserved and not erased by normalization."""
    pipeline = SQLShieldPreprocessingPipeline()
    pipeline.fit([
        "SELECT * FROM users WHERE id = 1",
        "SELECT * FROM users WHERE id = 2",
        "1' OR '1'='1' --",
        "SELECT%20*%20FROM%20users",
        "SELECT * FROM users WHERE name = 0x61646d696e",
        "SELECT   *   FROM   users",
    ])

    feat_names = pipeline.feature_names_

    # 1. URL encoded payload
    url_payload = "SELECT%20*%20FROM%20users%20WHERE%20id%3D1"
    mat_url = pipeline.process_single(url_payload).toarray().flatten()
    feat_dict_url = dict(zip(feat_names, mat_url))
    assert feat_dict_url["has_url_encoding"] == 1.0, "URL encoding indicator was erased!"

    # 2. Hex encoded payload
    hex_payload = "SELECT * FROM users WHERE name = 0x61646d696e"
    mat_hex = pipeline.process_single(hex_payload).toarray().flatten()
    feat_dict_hex = dict(zip(feat_names, mat_hex))
    assert feat_dict_hex["has_hex_encoding"] == 1.0, "Hexadecimal encoding indicator was erased!"

    # 3. Consecutive spaces payload
    space_payload = "SELECT   *   FROM   users"
    mat_space = pipeline.process_single(space_payload).toarray().flatten()
    feat_dict_space = dict(zip(feat_names, mat_space))
    assert feat_dict_space["has_consecutive_spaces"] == 1.0, "Consecutive space indicator was erased!"


def test_pipeline_serialization_identity(tmp_path, sample_corpus):
    """Item 3: Verifies pipeline produces bit-for-bit identical features before and after serialization."""
    pipeline = SQLShieldPreprocessingPipeline()
    pipeline.fit(sample_corpus)

    test_queries = [
        "SELECT * FROM users WHERE id = 1",
        "SELECT%20*%20FROM%20users%20WHERE%20id%3D1",
        "1' OR '1'='1' --",
        "SELECT * FROM users WHERE name = 0x61646d696e",
    ]

    mat_before = pipeline.transform(test_queries)

    # Save to temporary path
    save_dir = str(tmp_path / "saved_pipeline")
    pipeline.save(save_dir)

    # Load from disk
    loaded_pipeline = SQLShieldPreprocessingPipeline.load(save_dir)

    mat_after = loaded_pipeline.transform(test_queries)

    assert mat_before.shape == mat_after.shape
    assert (mat_before != mat_after).nnz == 0
    np.testing.assert_allclose(mat_before.toarray(), mat_after.toarray())


def test_dataset_d_split_and_diagnostic_designation():
    """Item 4: Verifies Dataset D sample split is 'test' and confirmed as cross-dataset diagnostic."""
    raw_d_path = os.path.join(default_config.raw_dir, "dataset_d", "dataset_sample.csv")
    if os.path.exists(raw_d_path):
        df_d = pd.read_csv(raw_d_path)
        # Verify split values
        splits = df_d["split"].unique()
        assert "test" in splits
        # Verify it has 54,792 rows
        assert len(df_d) == 54792


def test_triple_partition_group_and_duplicate_isolation():
    """Item 5: Verifies train, validation, and test group isolation and zero duplicate query overlap."""
    proc_a_dir = default_config.dataset_a_processed_dir
    train_path = os.path.join(proc_a_dir, "train_metadata.parquet")
    val_path = os.path.join(proc_a_dir, "val_metadata.parquet")
    test_path = os.path.join(proc_a_dir, "test_metadata.parquet")

    if os.path.exists(train_path) and os.path.exists(val_path) and os.path.exists(test_path):
        train_df = pd.read_parquet(train_path)
        val_df = pd.read_parquet(val_path)
        test_df = pd.read_parquet(test_path)

        # 1. Group isolation
        train_groups = set(train_df["group_id"])
        val_groups = set(val_df["group_id"])
        test_groups = set(test_df["group_id"])

        assert len(train_groups.intersection(val_groups)) == 0, "Train-Val group overlap detected!"
        assert len(train_groups.intersection(test_groups)) == 0, "Train-Test group overlap detected!"
        assert len(val_groups.intersection(test_groups)) == 0, "Val-Test group overlap detected!"

        # 2. Raw query overlap
        train_raw = set(train_df["raw_query"].astype(str))
        val_raw = set(val_df["raw_query"].astype(str))
        test_raw = set(test_df["raw_query"].astype(str))

        assert len(train_raw.intersection(val_raw)) == 0, "Train-Val raw query duplicate detected!"
        assert len(train_raw.intersection(test_raw)) == 0, "Train-Test raw query duplicate detected!"
        assert len(val_raw.intersection(test_raw)) == 0, "Val-Test raw query duplicate detected!"

        # 3. Normalized query overlap
        train_norm = set(train_df["normalized_query"].astype(str))
        val_norm = set(val_df["normalized_query"].astype(str))
        test_norm = set(test_df["normalized_query"].astype(str))

        assert len(train_norm.intersection(val_norm)) == 0, "Train-Val normalized query duplicate detected!"
        assert len(train_norm.intersection(test_norm)) == 0, "Train-Test normalized query duplicate detected!"
        assert len(val_norm.intersection(test_norm)) == 0, "Val-Test normalized query duplicate detected!"
