"""Unit and Integration Tests for System Health and Configuration."""

from fastapi.testclient import TestClient


def test_root_endpoint(client: TestClient) -> None:
    """Verify that root endpoint returns operational metadata."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["platform"] == "SQLShield"
    assert "version" in data
    assert data["status"] == "operational"
    assert data["health"] == "/api/v1/health"


def test_health_endpoint(client: TestClient) -> None:
    """Verify health endpoint structure and component readiness."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "environment" in data
    assert "database_connected" in data
    assert "components" in data
    assert "database" in data["components"]


def test_cors_headers(client: TestClient) -> None:
    """Verify that CORS middleware headers are properly returned for allowed origins."""
    headers = {
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "GET",
    }
    response = client.options("/api/v1/health", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
