"""Tests for the Machine Learning Model Adapter."""

import os
import pytest

from ml.src.hybrid.ml_adapter import MLModelAdapter
from ml.src.hybrid.risk_result import ComponentStatus


def test_ml_adapter_initialization():
    """Verify that the champion model and pipeline load successfully with correct metadata."""
    adapter = MLModelAdapter()
    assert adapter.is_available is True
    assert adapter.MODEL_ID == "EXP-06-SVM-C1.0"
    assert adapter.MODEL_VERSION == "1.0.0"
    assert adapter.operating_threshold == 0.21


def test_ml_adapter_predict_benign():
    """Verify prediction on a standard benign query."""
    adapter = MLModelAdapter()
    result = adapter.predict("SELECT id, username FROM users WHERE status = 'active';")

    assert result.status == ComponentStatus.AVAILABLE
    assert result.model_id == "EXP-06-SVM-C1.0"
    assert 0.0 <= result.malicious_probability <= 1.0
    assert result.malicious_probability < 0.21
    assert result.predicted_class == 0
    assert result.inference_time_ms > 0.0


def test_ml_adapter_predict_malicious():
    """Verify prediction on an obvious SQL injection payload."""
    adapter = MLModelAdapter()
    result = adapter.predict("SELECT * FROM users WHERE id = 1 UNION SELECT null, username, password FROM admin--")

    assert result.status == ComponentStatus.AVAILABLE
    assert result.malicious_probability >= 0.21
    assert result.predicted_class == 1
    assert result.operating_threshold == 0.21


def test_ml_adapter_predict_batch():
    """Verify batch predictions are consistent with individual predictions."""
    adapter = MLModelAdapter()
    queries = [
        "SELECT 1 FROM dual;",
        "' UNION SELECT 1, @@version, user() --",
        "SELECT name, price FROM products WHERE category = 'electronics' ORDER BY price ASC;",
    ]

    batch_results = adapter.predict_batch(queries)
    assert len(batch_results) == 3

    for q, b_res in zip(queries, batch_results):
        s_res = adapter.predict(q)
        assert b_res.status == ComponentStatus.AVAILABLE
        assert b_res.predicted_class == s_res.predicted_class
        assert pytest.approx(b_res.malicious_probability, abs=1e-3) == s_res.malicious_probability


def test_ml_adapter_edge_inputs():
    """Verify robust handling of edge cases (None, empty, long strings)."""
    adapter = MLModelAdapter()

    res_none = adapter.predict(None)
    assert res_none.status == ComponentStatus.AVAILABLE
    assert res_none.predicted_class == 0

    res_empty = adapter.predict("")
    assert res_empty.status == ComponentStatus.AVAILABLE
    assert res_empty.predicted_class == 0

    long_query = "SELECT " + ", ".join([f"col_{i}" for i in range(500)]) + " FROM table_test;"
    res_long = adapter.predict(long_query)
    assert res_long.status == ComponentStatus.AVAILABLE


def test_ml_adapter_empty_batch():
    """Verify empty query list returns empty result list."""
    adapter = MLModelAdapter()
    assert adapter.predict_batch([]) == []


def test_ml_adapter_missing_artifacts_fallback():
    """Verify graceful degraded handling when model artifacts cannot be loaded."""
    adapter = MLModelAdapter(
        model_path="nonexistent/path/model.joblib",
        pipeline_path="nonexistent/path/pipeline.joblib",
    )
    assert adapter.is_available is False

    res = adapter.predict("SELECT 1;")
    assert res.status == ComponentStatus.UNAVAILABLE
    assert res.predicted_class == 0
    assert res.malicious_probability == 0.0
    assert "not found" in (res.error_message or "").lower()

    batch_res = adapter.predict_batch(["SELECT 1;", "SELECT 2;"])
    assert len(batch_res) == 2
    assert all(r.status == ComponentStatus.UNAVAILABLE for r in batch_res)
