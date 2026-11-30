"""Integration and Unit Tests for Single Query Detection API (POST /api/v1/detect)."""

from fastapi.testclient import TestClient


def test_detect_benign_query_allow(client: TestClient) -> None:
    """Verify that a benign SELECT query results in an ALLOW policy decision."""
    payload = {
        "query": "SELECT id, username, email FROM users WHERE id = 42",
        "dbms": "postgresql"
    }
    response = client.post("/api/v1/detect", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["final_decision"] == "ALLOW"
    assert data["risk_score"] < 20.0
    assert data["risk_level"] == "LOW"
    assert "request_id" in data
    assert data["query_length"] == len(payload["query"])

    # ML result verification
    ml_res = data["ml_result"]
    assert ml_res["status"] == "available"
    assert ml_res["operating_threshold"] == 0.21
    assert ml_res["prediction"] == 0  # Benign

    # Rule result verification
    rule_res = data["rule_result"]
    assert rule_res["status"] == "available"
    assert rule_res["matched"] is False
    assert len(rule_res["matches"]) == 0

    # Anomaly result verification (observation mode)
    anomaly_res = data["anomaly_result"]
    assert anomaly_res["status"] == "available"
    assert anomaly_res["observation_mode"] is True
    assert anomaly_res["weight"] == 0.0

    # Response headers
    assert "X-Request-ID" in response.headers
    assert "X-Process-Time-Ms" in response.headers


def test_detect_sqli_union_block(client: TestClient) -> None:
    """Verify that a classic UNION-based SQLi results in a BLOCK policy decision."""
    payload = {
        "query": "SELECT * FROM products WHERE category = 'books' UNION SELECT 1, table_name, 3, 4 FROM information_schema.tables--",
        "dbms": "mysql"
    }
    response = client.post("/api/v1/detect", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["final_decision"] == "BLOCK"
    assert data["risk_score"] >= 70.0
    assert data["risk_level"] in ("CRITICAL", "HIGH")

    # Decision and rule should block
    assert data["rule_result"]["matched"] is True
    assert len(data["rule_result"]["matches"]) > 0

    # Rule matches should contain rule_id and rule_name
    match_ids = [m["rule_id"] for m in data["rule_result"]["matches"]]
    match_names = [m["rule_name"].upper() for m in data["rule_result"]["matches"]]
    assert "RULE-SQLI-002" in match_ids or any("UNION" in name for name in match_names)


def test_detect_tautology_sqli_block(client: TestClient) -> None:
    """Verify boolean tautology injection detection."""
    payload = {
        "query": "admin' OR '1'='1' --"
    }
    response = client.post("/api/v1/detect", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["final_decision"] in ("BLOCK", "REVIEW")
    assert data["risk_score"] >= 40.0
    assert data["rule_result"]["matched"] is True
    match_ids = [m["rule_id"] for m in data["rule_result"]["matches"]]
    match_names = [m["rule_name"].upper() for m in data["rule_result"]["matches"]]
    assert "RULE-SQLI-001" in match_ids or any("TAUTOLOGY" in name for name in match_names)


def test_detect_empty_query_rejected(client: TestClient) -> None:
    """Verify empty query string is rejected with 422 Unprocessable Entity."""
    response = client.post("/api/v1/detect", json={"query": ""})
    assert response.status_code == 422
    data = response.json()
    assert "detail" in data


def test_detect_whitespace_query_rejected(client: TestClient) -> None:
    """Verify whitespace-only query is rejected with 422 Unprocessable Entity."""
    response = client.post("/api/v1/detect", json={"query": "     \n\t  "})
    assert response.status_code == 422
    data = response.json()
    assert "detail" in data


def test_detect_oversized_query_rejected(client: TestClient) -> None:
    """Verify query exceeding maximum length (8192) is rejected with 422."""
    huge_query = "SELECT " + ("a" * 8200)
    response = client.post("/api/v1/detect", json={"query": huge_query})
    assert response.status_code == 422
    data = response.json()
    assert "detail" in data


def test_detect_invalid_dbms_rejected(client: TestClient) -> None:
    """Verify unsupported DBMS type is rejected with 422."""
    response = client.post("/api/v1/detect", json={"query": "SELECT 1", "dbms": "redis"})
    assert response.status_code == 422


def test_detect_safe_metadata_accepted(client: TestClient) -> None:
    """Verify optional safe metadata is accepted without error."""
    payload = {
        "query": "SELECT * FROM accounts WHERE id = 10",
        "metadata": {
            "source_ip": "192.168.1.100",
            "endpoint": "/user/profile",
            "session_id": "sess-xyz"
        }
    }
    response = client.post("/api/v1/detect", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["final_decision"] == "ALLOW"
