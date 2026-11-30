"""Tests for Platform Readiness Probe (/api/v1/ready)."""

from fastapi.testclient import TestClient


def test_readiness_probe_success(client: TestClient) -> None:
    """Verify that readiness probe returns 200 and operational component statuses."""
    response = client.get("/api/v1/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["ready"] is True
    assert data["status"] in ["ready", "degraded"]
    assert "timestamp" in data
    assert "components" in data

    components = data["components"]
    assert "supervised_ml" in components
    assert "rule_engine" in components
    assert "hybrid_engine" in components
    assert "isolation_forest" in components
    assert "shap_explainer" in components

    # Required components must be available
    assert components["supervised_ml"]["status"] == "available"
    assert components["supervised_ml"]["required"] is True

    assert components["rule_engine"]["status"] == "available"
    assert components["rule_engine"]["required"] is True

    assert components["hybrid_engine"]["status"] == "available"
    assert components["hybrid_engine"]["required"] is True


def test_readiness_header_propagation(client: TestClient) -> None:
    """Verify that readiness responses include tracing headers."""
    response = client.get("/api/v1/ready")
    assert response.status_code == 200
    assert "X-Request-ID" in response.headers
    assert "X-Process-Time-Ms" in response.headers
