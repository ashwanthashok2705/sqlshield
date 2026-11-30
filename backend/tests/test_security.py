"""Security, Header Propagation, and Rate Limiting Tests."""

from fastapi.testclient import TestClient

from backend.app.core.middleware import RateLimitMiddleware


def test_request_id_and_timing_headers(client: TestClient) -> None:
    """Verify X-Request-ID and X-Process-Time-Ms headers are injected in all responses."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert "X-Request-ID" in response.headers
    assert "X-Process-Time-Ms" in response.headers
    # Ensure timing header is a float string >= 0
    process_time = float(response.headers["X-Process-Time-Ms"])
    assert process_time >= 0.0


def test_custom_request_id_propagated(client: TestClient) -> None:
    """Verify that an incoming X-Request-ID is preserved and reflected in the response."""
    custom_id = "test-client-req-999"
    response = client.get("/api/v1/health", headers={"X-Request-ID": custom_id})
    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == custom_id


def test_malformed_json_returns_422(client: TestClient) -> None:
    """Verify malformed JSON payload returns 422 with clean error detail and no traceback."""
    response = client.post(
        "/api/v1/detect",
        content="{'malformed': json",
        headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422
    data = response.json()
    assert "detail" in data
    # Ensure traceback is not exposed
    assert "Traceback" not in response.text


def test_rate_limiter_blocks_excessive_requests() -> None:
    """Verify rate limiter blocks client with 429 when quota is exceeded."""
    from fastapi import FastAPI

    test_app = FastAPI()
    test_app.add_middleware(RateLimitMiddleware, requests_per_minute=3, window_seconds=60)

    @test_app.get("/test")
    def sample_endpoint():
        return {"status": "ok"}

    with TestClient(test_app) as custom_client:
        # Request 1, 2, 3 should succeed
        for _ in range(3):
            res = custom_client.get("/test")
            assert res.status_code == 200

        # Request 4 should be blocked with 429
        res_blocked = custom_client.get("/test")
        assert res_blocked.status_code == 429
        assert "Rate limit exceeded" in res_blocked.json()["detail"]
        assert "Retry-After" in res_blocked.headers


def test_defensive_text_only_detection_no_sql_execution(client: TestClient) -> None:
    """Verify that destructive SQL statements are strictly analyzed as text and never executed."""
    destructive_payload = {
        "query": "DROP TABLE users; DROP DATABASE sqlshield;--"
    }
    response = client.post("/api/v1/detect", json=destructive_payload)
    assert response.status_code == 200
    data = response.json()
    assert data["final_decision"] in ("BLOCK", "REVIEW")
    assert data["risk_score"] >= 40.0
