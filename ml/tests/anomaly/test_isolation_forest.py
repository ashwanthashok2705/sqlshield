"""Unit and Integration Tests for SQLShield Isolation Forest Anomaly Detection (Phase 7)."""

import os
import shutil
import tempfile
import numpy as np
import pytest

from ml.src.anomaly.anomaly_config import AnomalyConfig
from ml.src.anomaly.anomaly_result import AnomalyDetectionResult
from ml.src.anomaly.isolation_forest_detector import IsolationForestDetector
from ml.src.hybrid.risk_result import ComponentStatus


def test_detector_initialization_and_availability():
    """Verify detector initializes properly from saved artifacts."""
    detector = IsolationForestDetector()
    assert detector.is_available is True
    assert detector.model is not None
    assert detector.threshold_ > 0.0
    assert len(detector.feature_names_) == 52


def test_detector_single_query_benign_and_anomaly():
    """Verify single query scoring, contracts, and score directions."""
    detector = IsolationForestDetector()

    # Typical benign query
    benign_query = "SELECT id, username, email FROM users WHERE department_id = 42;"
    res_b = detector.predict(benign_query)

    assert isinstance(res_b, AnomalyDetectionResult)
    assert res_b.model_id == "ISO-FOREST-52F"
    assert res_b.status == ComponentStatus.AVAILABLE
    assert res_b.feature_count == 52
    assert res_b.inference_time_ms > 0.0

    # Inlier should have raw_score >= 0.0
    assert res_b.raw_score >= 0.0
    assert res_b.is_anomaly is False
    assert 0.0 <= res_b.normalized_score <= 1.0

    # Highly unusual query with hex encoding, massive comment markers, high entropy
    weird_query = (
        "SELECT * FROM tbl WHERE id = 0x61646d696e "
        + "/*" * 10
        + "*/ " * 10
        + "-- -- -- -- "
        + "AND 99=99 " * 15
    )
    res_w = detector.predict(weird_query)
    assert isinstance(res_w, AnomalyDetectionResult)
    # The anomaly score of the unusual query should be strictly higher than the benign query
    assert res_w.anomaly_score > res_b.anomaly_score
    assert res_w.raw_score < res_b.raw_score


def test_detector_batch_prediction_consistency():
    """Verify batch prediction matches individual predictions and preserves order."""
    detector = IsolationForestDetector()
    queries = [
        "SELECT * FROM items;",
        "admin' --",
        "SELECT count(*) FROM orders WHERE status = 'delivered';",
    ]

    batch_results = detector.predict_batch(queries)
    assert len(batch_results) == 3

    for q, b_res in zip(queries, batch_results):
        s_res = detector.predict(q)
        assert abs(b_res.raw_score - s_res.raw_score) < 1e-4
        assert abs(b_res.anomaly_score - s_res.anomaly_score) < 1e-4
        assert b_res.is_anomaly == s_res.is_anomaly


def test_detector_edge_cases_and_resilience():
    """Verify handling of None, empty, whitespace, and extreme inputs."""
    detector = IsolationForestDetector()

    res_none = detector.predict(None)
    assert res_none.status == ComponentStatus.AVAILABLE
    assert res_none.is_anomaly is False

    res_empty = detector.predict("")
    assert res_empty.status == ComponentStatus.AVAILABLE
    assert res_empty.is_anomaly is False

    res_whitespace = detector.predict("    \n\t   ")
    assert res_whitespace.status == ComponentStatus.AVAILABLE

    # Extremely long string
    res_long = detector.predict("SELECT " + "a" * 10000)
    assert res_long.status == ComponentStatus.AVAILABLE
    assert res_long.feature_count == 52


def test_detector_serialization_and_roundtrip():
    """Verify model can be fitted, saved to temporary directory, and reloaded."""
    temp_dir = tempfile.mkdtemp()
    try:
        cfg = AnomalyConfig()
        cfg.anomaly_dir = temp_dir
        cfg.model_path = os.path.join(temp_dir, "isolation_forest_model.joblib")
        cfg.metadata_path = os.path.join(temp_dir, "isolation_forest_metadata.json")

        # Create synthetic 52-feature matrix
        np.random.seed(42)
        X_synth = np.random.randn(200, 52).astype(np.float32)
        fnames = [f"feat_{i}" for i in range(52)]

        detector = IsolationForestDetector(config=cfg)
        detector.fit(X_synth, feature_names=fnames)
        detector.save(output_dir=temp_dir)

        assert os.path.exists(cfg.model_path)
        assert os.path.exists(cfg.metadata_path)

        # Reload from temp directory
        reloaded = IsolationForestDetector(config=cfg)
        assert reloaded.is_available is True
        assert reloaded.threshold_ == detector.threshold_
        assert reloaded.feature_names_ == fnames

        res = reloaded.predict("SELECT 1;")
        assert res.status == ComponentStatus.AVAILABLE
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_detector_graceful_degradation_when_artifact_missing():
    """Verify that detector enters degraded status if model file is missing without crashing."""
    cfg = AnomalyConfig()
    cfg.model_path = "C:/invalid/path/nonexistent_model.joblib"

    detector = IsolationForestDetector(config=cfg)
    assert detector.is_available is False

    res = detector.predict("SELECT * FROM users;")
    assert res.status in [ComponentStatus.DEGRADED, ComponentStatus.ERROR]
    assert res.is_anomaly is False
    assert res.error_message is not None

    batch_res = detector.predict_batch(["SELECT 1;", "SELECT 2;"])
    assert len(batch_res) == 2
    assert batch_res[0].status == ComponentStatus.DEGRADED


def test_detector_score_equivalence_regression():
    """Regression test: verify optimized raw_score derivation is bitwise equivalent to decision_function."""
    detector = IsolationForestDetector()
    test_queries = [
        "SELECT id, username FROM users WHERE active = 1;",
        "' UNION SELECT null, username, password FROM administrators --",
        "SELECT * FROM items WHERE price < 50.00;",
        "admin' OR '1'='1' --",
        "SELECT COUNT(*) FROM logs WHERE event_time > NOW() - INTERVAL 1 DAY;",
        "0x2720554e494f4e2053454c45435420312c322c33202d2d",
        "SELECT " + "col, " * 50 + "col FROM tbl;",
        "",
        "SELECT 1;",
    ]

    for q in test_queries:
        res = detector.predict(q)
        vec = detector.feature_extractor.extract_features_single(q)
        x_arr = np.array([vec], dtype=np.float32)

        # Expected direct scikit-learn values
        expected_raw = float(detector.model.decision_function(x_arr)[0])
        expected_paper = float(-detector.model.score_samples(x_arr)[0])
        expected_norm = detector._normalize_score(expected_paper)
        expected_is_anom = bool(expected_raw < 0.0)

        # Strict exact floating point equality
        assert res.raw_score == expected_raw
        assert res.anomaly_score == expected_paper
        assert res.normalized_score == expected_norm
        assert res.is_anomaly == expected_is_anom

    # Batch regression
    batch_res = detector.predict_batch(test_queries)
    feat_mat = detector.feature_extractor.transform(test_queries)
    if hasattr(feat_mat, "toarray"):
        feat_arr = feat_mat.toarray().astype(np.float32)
    else:
        feat_arr = np.asarray(feat_mat, dtype=np.float32)

    expected_batch_raw = detector.model.decision_function(feat_arr)
    expected_batch_paper = -detector.model.score_samples(feat_arr)

    for i in range(len(test_queries)):
        assert batch_res[i].raw_score == float(expected_batch_raw[i])
        assert batch_res[i].anomaly_score == float(expected_batch_paper[i])
        assert batch_res[i].is_anomaly == bool(expected_batch_raw[i] < 0.0)
