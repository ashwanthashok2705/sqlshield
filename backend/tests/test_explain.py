"""Integration and Unit Tests for SHAP Explainability API (POST /api/v1/explain)."""

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import settings


@pytest.fixture
def explanation_headers(client):
    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    assert response.status_code == 200
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_explain_valid_injection_query(client: TestClient, explanation_headers) -> None:
    """Verify SHAP explanation generation for a SQL injection payload."""
    payload = {"query": "SELECT * FROM users WHERE id = 1 UNION SELECT 1, null, version()--", "top_k": 5}
    response = client.post("/api/v1/explain", headers=explanation_headers, json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["status"] == "available"
    assert data["query"] == payload["query"]
    assert data["actual_decision"] in ("MALICIOUS", "BENIGN")
    assert isinstance(data["calibrated_probability"], float)
    assert 0.0 <= data["calibrated_probability"] <= 1.0

    # Explicit uncalibrated margin semantics
    assert data["explained_output_type"] == "uncalibrated_ensemble_decision_margin"
    assert isinstance(data["base_value"], float)
    assert isinstance(data["shap_decision_margin"], float)

    # Top features
    assert len(data["top_positive_features"]) <= 5
    assert len(data["top_negative_features"]) <= 5
    for feat in data["top_positive_features"]:
        assert "feature_name" in feat
        assert "shap_value" in feat
        assert "feature_value" in feat
        assert feat["contribution"] == "positive"
        assert feat["shap_value"] >= 0

    # Additivity delta must be tiny (floating point epsilon)
    assert abs(data["additivity_delta"]) < 1e-4

    # Human-readable summary
    assert isinstance(data["human_readable_summary"], str)
    assert len(data["human_readable_summary"]) > 0


def test_explain_benign_query(client: TestClient, explanation_headers) -> None:
    """Verify SHAP explanation for a benign query."""
    payload = {"query": "SELECT name FROM employees WHERE department_id = 5", "top_k": 3}
    response = client.post("/api/v1/explain", headers=explanation_headers, json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["status"] == "available"
    assert data["actual_decision"] == "BENIGN"
    assert data["calibrated_probability"] < 0.21
    assert data["explained_output_type"] == "uncalibrated_ensemble_decision_margin"


def test_explain_prediction_invariance(client: TestClient, explanation_headers) -> None:
    """Verify that explain endpoint prediction matches detect endpoint prediction exactly."""
    query = "SELECT * FROM credit_cards WHERE exp_month = '12' OR '1'='1'"

    # 1. Detect call
    detect_res = client.post("/api/v1/detect", json={"query": query})
    assert detect_res.status_code == 200
    detect_data = detect_res.json()
    ml_prob = detect_data["ml_result"]["probability"]

    # 2. Explain call
    explain_res = client.post("/api/v1/explain", headers=explanation_headers, json={"query": query, "top_k": 5})
    assert explain_res.status_code == 200
    explain_data = explain_res.json()

    # Probabilities must match within floating point precision
    assert abs(explain_data["calibrated_probability"] - ml_prob) < 1e-6


def test_explain_empty_query_rejected(client: TestClient, explanation_headers) -> None:
    """Verify empty query string is rejected with 422."""
    response = client.post("/api/v1/explain", headers=explanation_headers, json={"query": ""})
    assert response.status_code == 422


def test_explain_top_k_bounds(client: TestClient, explanation_headers) -> None:
    """Verify top_k bounds validation (min 1, max 50)."""
    # top_k = 0 -> rejected
    res_zero = client.post("/api/v1/explain", headers=explanation_headers, json={"query": "SELECT 1", "top_k": 0})
    assert res_zero.status_code == 422

    # top_k = 51 -> rejected
    res_huge = client.post("/api/v1/explain", headers=explanation_headers, json={"query": "SELECT 1", "top_k": 51})
    assert res_huge.status_code == 422
