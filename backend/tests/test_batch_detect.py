"""Integration and Unit Tests for Batch Detection API (POST /api/v1/detect/batch)."""

from fastapi.testclient import TestClient


def test_batch_detect_valid_queries(client: TestClient) -> None:
    """Verify batch detection processes multiple queries and preserves input order."""
    payload = {
        "queries": [
            {"query": "SELECT id, name FROM users WHERE id = 1"},
            {"query": "SELECT * FROM products WHERE id = 1 UNION SELECT 1, null, 3--"},
            {"query": "SELECT count(*) FROM orders WHERE status = 'pending'"}
        ]
    }
    response = client.post("/api/v1/detect/batch", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["total_queries"] == 3
    assert data["processed_count"] == 3
    assert data["successful_count"] == 3
    assert data["failed_count"] == 0
    assert len(data["results"]) == 3

    # Check ordering preservation
    assert data["results"][0]["index"] == 0
    assert data["results"][0]["success"] is True
    assert data["results"][0]["data"]["final_decision"] == "ALLOW"

    assert data["results"][1]["index"] == 1
    assert data["results"][1]["success"] is True
    assert data["results"][1]["data"]["final_decision"] == "BLOCK"

    assert data["results"][2]["index"] == 2
    assert data["results"][2]["success"] is True
    assert data["results"][2]["data"]["final_decision"] == "ALLOW"


def test_batch_detect_empty_batch_rejected(client: TestClient) -> None:
    """Verify empty query list in batch request is rejected with 422."""
    payload = {"queries": []}
    response = client.post("/api/v1/detect/batch", json=payload)
    assert response.status_code == 422


def test_batch_detect_exceeds_max_batch_size(client: TestClient) -> None:
    """Verify batch request exceeding max batch size (100) is rejected with 422."""
    payload = {
        "queries": [{"query": f"SELECT {i}"} for i in range(101)]
    }
    response = client.post("/api/v1/detect/batch", json=payload)
    assert response.status_code == 422


def test_batch_detect_max_allowed_batch_size(client: TestClient) -> None:
    """Verify batch request with exactly 100 queries is accepted and processed."""
    payload = {
        "queries": [{"query": f"SELECT id FROM items WHERE id = {i}"} for i in range(100)]
    }
    response = client.post("/api/v1/detect/batch", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["total_queries"] == 100
    assert data["successful_count"] == 100
    assert len(data["results"]) == 100
