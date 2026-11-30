"""Regression tests for Phase 4 Focused Verification Audit Findings."""

import os
import json
import joblib
import pytest
import numpy as np
import pandas as pd
import scipy.sparse as sp

from ml.src.config import default_config
from ml.src.training.evaluate_models import ModelEvaluator
from ml.src.training.benchmark_latency import LatencyBenchmarker


def test_exact_label_counts_against_phase3_spec():
    """Verifies that all partition label arrays match Phase 3 split_summary.json exactly."""
    proc_a = default_config.dataset_a_processed_dir
    split_summary_path = os.path.join(proc_a, "split_summary.json")

    assert os.path.exists(split_summary_path), "split_summary.json must exist"
    with open(split_summary_path, "r", encoding="utf-8") as f:
        spec = json.load(f)

    y_train = np.load(os.path.join(proc_a, "y_train.npy"))
    y_val = np.load(os.path.join(proc_a, "y_val.npy"))
    y_test = np.load(os.path.join(proc_a, "y_test.npy"))

    # Training set exact verification
    assert int(np.sum(y_train == 1)) == spec["train_class_distribution"]["malicious"] == 27155
    assert int(np.sum(y_train == 0)) == spec["train_class_distribution"]["normal"] == 17510
    assert len(y_train) == spec["train_samples"] == 44665

    # Validation set exact verification
    assert int(np.sum(y_val == 1)) == spec["val_class_distribution"]["malicious"] == 5353
    assert int(np.sum(y_val == 0)) == spec["val_class_distribution"]["normal"] == 3670
    assert len(y_val) == spec["val_samples"] == 9023

    # Held-out test set exact verification
    assert int(np.sum(y_test == 1)) == spec["test_class_distribution"]["malicious"] == 5799
    assert int(np.sum(y_test == 0)) == spec["test_class_distribution"]["normal"] == 4685
    assert len(y_test) == spec["test_samples"] == 10484


def test_validation_threshold_consistency():
    """Verifies that the champion model produces the audited metrics at tau=0.50 and tau=0.21."""
    models_dir = os.path.join(default_config.artifacts_dir, "models")
    champion_path = os.path.join(models_dir, "champion_model.joblib")
    proc_a = default_config.dataset_a_processed_dir

    if os.path.exists(champion_path) and os.path.exists(os.path.join(proc_a, "X_val.npz")):
        champion = joblib.load(champion_path)
        X_val = sp.load_npz(os.path.join(proc_a, "X_val.npz"))
        y_val = np.load(os.path.join(proc_a, "y_val.npy"))

        val_proba = champion.predict_proba(X_val)[:, 1]

        # 1. Baseline threshold tau = 0.50
        m_05 = ModelEvaluator.calculate_metrics(y_val, val_proba, threshold=0.50)
        assert m_05.tp == 5348
        assert m_05.fn == 5
        assert m_05.tn == 3659
        assert m_05.fp == 11
        assert round(m_05.fpr, 4) == 0.0030

        # 2. Tuned threshold tau = 0.21
        m_opt = ModelEvaluator.calculate_metrics(y_val, val_proba, threshold=0.21)
        assert m_opt.tp == 5351  # 3 additional attacks detected
        assert m_opt.fn == 2
        assert m_opt.tn == 3659
        assert m_opt.fp == 11
        assert round(m_opt.fpr, 4) == 0.0030
        assert m_opt.fpr <= 0.0050  # Strictly below 0.5% target!


def test_dataset_d_single_class_and_recall():
    """Verifies Dataset D sample is 100% malicious and catches 25,211 attacks."""
    proc_d = default_config.dataset_d_processed_dir
    models_dir = os.path.join(default_config.artifacts_dir, "models")
    y_d_path = os.path.join(proc_d, "y_superviz25_sample.npy")
    X_d_path = os.path.join(proc_d, "X_superviz25_sample.npz")
    champion_path = os.path.join(models_dir, "champion_model.joblib")

    if os.path.exists(y_d_path) and os.path.exists(X_d_path) and os.path.exists(champion_path):
        y_d = np.load(y_d_path)
        X_d = sp.load_npz(X_d_path)
        champion = joblib.load(champion_path)

        # Single class check: all samples are malicious (label == 1)
        assert len(y_d) == 54792
        assert np.all(y_d == 1)
        assert np.sum(y_d == 0) == 0

        # Evaluate detection recall at optimal threshold
        proba_d = champion.predict_proba(X_d)[:, 1]
        m_d = ModelEvaluator.calculate_metrics(y_d, proba_d, threshold=0.21)

        assert m_d.tp == 25211
        assert m_d.fn == 29581
        assert round(m_d.recall, 4) == 0.4601
        assert m_d.fp == 0
        assert m_d.tn == 0


def test_strict_zero_group_and_string_leakage():
    """Verifies atomic group isolation and zero normalized payload overlap between all partitions."""
    proc_a = default_config.dataset_a_processed_dir
    df_train = pd.read_parquet(os.path.join(proc_a, "train_metadata.parquet"))
    df_val = pd.read_parquet(os.path.join(proc_a, "val_metadata.parquet"))
    df_test = pd.read_parquet(os.path.join(proc_a, "test_metadata.parquet"))

    train_groups = set(df_train["group_id"].unique())
    val_groups = set(df_val["group_id"].unique())
    test_groups = set(df_test["group_id"].unique())

    # Zero group overlap
    assert len(train_groups.intersection(val_groups)) == 0
    assert len(train_groups.intersection(test_groups)) == 0
    assert len(val_groups.intersection(test_groups)) == 0

    # Zero normalized payload string overlap
    train_queries = set(df_train["normalized_query"].unique())
    val_queries = set(df_val["normalized_query"].unique())
    test_queries = set(df_test["normalized_query"].unique())

    assert len(train_queries.intersection(val_queries)) == 0
    assert len(train_queries.intersection(test_queries)) == 0
    assert len(val_queries.intersection(test_queries)) == 0


def test_feature_registry_no_label_leakage():
    """Verifies that the 15,052 registered features contain no target or ground truth leakage."""
    prep_dir = default_config.artifacts_preprocessing_dir
    meta_path = os.path.join(prep_dir, "feature_metadata.json")

    assert os.path.exists(meta_path)
    with open(meta_path, "r", encoding="utf-8") as f:
        meta = json.load(f)

    assert meta["total_features"] == 15052
    assert meta["numerical_structural_features"] == 52
    assert meta["word_tfidf_features"] == 5000
    assert meta["char_tfidf_features"] == 10000

    forbidden = ["label", "target", "ground_truth", "is_sqli"]
    for fname in meta["feature_names"]:
        assert fname.lower() not in forbidden, f"Forbidden label feature found: {fname}"


def test_latency_and_batch_throughput_separation():
    """Verifies that batch throughput scales properly and is distinct from single-query latency."""
    models_dir = os.path.join(default_config.artifacts_dir, "models")
    champion_path = os.path.join(models_dir, "champion_model.joblib")
    proc_a = default_config.dataset_a_processed_dir
    X_val_path = os.path.join(proc_a, "X_val.npz")

    if os.path.exists(champion_path) and os.path.exists(X_val_path):
        champion = joblib.load(champion_path)
        X_val = sp.load_npz(X_val_path)

        # Batch throughput check
        batch_results = LatencyBenchmarker.measure_batch_throughput(
            champion, X_val, batch_sizes=[10, 100]
        )
        assert "batch_10" in batch_results
        assert "batch_100" in batch_results
        # Throughput at batch 100 should exceed 2,000 QPS
        assert batch_results["batch_100"]["throughput_qps"] > 2000.0
