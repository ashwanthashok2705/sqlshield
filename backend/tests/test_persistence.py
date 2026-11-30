"""Detection History Persistence and Audit Logging Integration Tests."""

import uuid
import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import settings
from backend.app.core.security import hash_query


def get_token(client: TestClient, username: str, password: str) -> str:
    """Helper to login and obtain an access token."""
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_single_detection_persistence_and_privacy(client: TestClient) -> None:
    """Verify single query detection is persistently logged with privacy guarantees."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    query_str = f"SELECT * FROM accounts WHERE id = {uuid.uuid4().int % 100000}"
    expected_hash = hash_query(query_str)

    # Submit detection
    detect_resp = client.post(
        "/api/v1/detect",
        json={"query": query_str},
    )
    assert detect_resp.status_code == 200
    det_data = detect_resp.json()
    assert det_data["decision"] == "ALLOW"

    # Query detection history
    hist_resp = client.get("/api/v1/history", headers=headers)
    assert hist_resp.status_code == 200
    hist_data = hist_resp.json()

    # Find the record by hash
    matching = [item for item in hist_data["items"] if item["input_hash"] == expected_hash]
    assert len(matching) >= 1
    record = matching[0]
    assert record["decision"] == "ALLOW"
    assert record["risk_score"] == pytest.approx(det_data["hybrid_risk_score"], abs=0.01)

    # Verify detail view adheres to privacy policy (raw query is NOT stored)
    detail_resp = client.get(f"/api/v1/history/{record['id']}", headers=headers)
    assert detail_resp.status_code == 200
    detail_data = detail_resp.json()
    assert detail_data["raw_sample_redacted"] == "[REDACTED_BY_POLICY]"
    assert query_str not in detail_data["raw_sample_redacted"]


def test_authenticated_detection_associates_user(client: TestClient) -> None:
    """Verify authenticated detection requests associate the user ID with detection_logs."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Retrieve current admin user ID
    me_resp = client.get("/api/v1/auth/me", headers=headers)
    user_id = me_resp.json()["id"]

    query_str = f"SELECT username FROM users WHERE user_id = {uuid.uuid4().int % 50000}"
    expected_hash = hash_query(query_str)

    # Submit authenticated detection
    detect_resp = client.post(
        "/api/v1/detect",
        headers=headers,
        json={"query": query_str},
    )
    assert detect_resp.status_code == 200

    # Retrieve history
    hist_resp = client.get("/api/v1/history", headers=headers)
    assert hist_resp.status_code == 200
    items = hist_resp.json()["items"]
    matching = [i for i in items if i["input_hash"] == expected_hash]
    assert len(matching) >= 1
    assert str(matching[0]["user_id"]) == str(user_id)


def test_batch_detection_persistence(client: TestClient) -> None:
    """Verify batch detection requests are persisted to detection_logs in single transaction."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    q1 = f"SELECT * FROM products WHERE code = '{uuid.uuid4().hex[:8]}'"
    q2 = f"SELECT * FROM orders WHERE order_num = {uuid.uuid4().int % 1000}"
    q3 = "SELECT * FROM users WHERE id = 1 OR 1=1 --"

    batch_resp = client.post(
        "/api/v1/detect/batch",
        json={"queries": [q1, q2, q3]},
    )
    assert batch_resp.status_code == 200
    b_data = batch_resp.json()
    assert b_data["processed_count"] == 3

    # Check that all 3 query hashes are logged
    h1, h2, h3 = hash_query(q1), hash_query(q2), hash_query(q3)
    hist_resp = client.get("/api/v1/history?size=50", headers=headers)
    assert hist_resp.status_code == 200
    all_hashes = {i["input_hash"] for i in hist_resp.json()["items"]}

    assert h1 in all_hashes
    assert h2 in all_hashes
    assert h3 in all_hashes


def test_history_record_deletion(client: TestClient) -> None:
    """Verify admin can delete a detection history record, creating an audit log."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    query_str = f"SELECT delete_test FROM dummy WHERE id = {uuid.uuid4().int % 1000}"
    client.post("/api/v1/detect", json={"query": query_str})

    hist_resp = client.get("/api/v1/history", headers=headers)
    q_hash = hash_query(query_str)
    records = [i for i in hist_resp.json()["items"] if i["input_hash"] == q_hash]
    assert len(records) >= 1
    target_id = records[0]["id"]

    # Delete record
    del_resp = client.delete(f"/api/v1/history/{target_id}", headers=headers)
    assert del_resp.status_code == 200

    # Ensure 404 on subsequent get
    assert client.get(f"/api/v1/history/{target_id}", headers=headers).status_code == 404


def test_readiness_probe_includes_postgres(client: TestClient) -> None:
    """Verify GET /api/v1/ready includes PostgreSQL connectivity status."""
    resp = client.get("/api/v1/ready")
    assert resp.status_code == 200
    data = resp.json()
    assert "postgresql" in data["components"]
    pg_status = data["components"]["postgresql"]
    assert pg_status["status"] == "available"
    assert "PostgreSQL connection operational" in pg_status["details"]


def test_audit_log_privacy(client: TestClient) -> None:
    """Verify audit logs never store credentials, password hashes, or sensitive tokens."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    audit_resp = client.get("/api/v1/audit-logs", headers=headers)
    assert audit_resp.status_code == 200
    logs = audit_resp.json()["items"]
    assert len(logs) > 0

    for entry in logs:
        assert entry["action"] in {
            "LOGIN_SUCCESS", "LOGIN_FAILED", "USER_CREATED", "USER_UPDATED",
            "ROLE_UPDATED", "STATUS_UPDATED", "USER_BOOTSTRAP", "TOKEN_REFRESH",
            "LOGOUT", "DETECTION_DELETED", "REFRESH_REUSE_DETECTED", "LOGIN_BLOCKED_INACTIVE"
        }
        details = entry.get("details")
        if details:
            details_str = str(details).lower()
            assert "password" not in details_str
            assert "secret" not in details_str
            assert "argon2" not in details_str
            assert "bearer" not in details_str
