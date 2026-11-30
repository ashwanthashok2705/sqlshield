"""Role-Based Access Control (RBAC) and User Management Integration Tests."""

import uuid
import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import settings


def get_token(client: TestClient, username: str, password: str) -> str:
    """Helper to login and obtain an access token."""
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"Login failed for {username}: {resp.text}"
    return resp.json()["access_token"]


def test_admin_user_provisioning_and_listing(client: TestClient) -> None:
    """Verify administrator can provision and list users."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Create new analyst user
    analyst_uname = f"analyst_{uuid.uuid4().hex[:6]}"
    analyst_email = f"{analyst_uname}@sqlshield.io"
    create_resp = client.post(
        "/api/v1/users",
        headers=headers,
        json={
            "username": analyst_uname,
            "email": analyst_email,
            "password": "AnalystSecurePass123!",
            "full_name": "Security Analyst",
            "role": "analyst",
        },
    )
    assert create_resp.status_code == 201
    user_data = create_resp.json()
    assert user_data["username"] == analyst_uname
    assert user_data["role"] == "analyst"
    assert user_data["is_active"] is True

    # List users
    list_resp = client.get("/api/v1/users", headers=headers)
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["total"] >= 2
    assert any(u["username"] == analyst_uname for u in list_data["items"])


def test_rbac_privilege_enforcement(client: TestClient) -> None:
    """Verify non-admin users cannot provision users or access admin routes."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)

    # Create a test developer user
    dev_uname = f"dev_{uuid.uuid4().hex[:6]}"
    dev_email = f"{dev_uname}@sqlshield.io"
    dev_pass = "DevSecurePass123!"

    client.post(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "username": dev_uname,
            "email": dev_email,
            "password": dev_pass,
            "full_name": "Application Developer",
            "role": "developer",
        },
    )

    dev_token = get_token(client, dev_uname, dev_pass)
    dev_headers = {"Authorization": f"Bearer {dev_token}"}

    # Developer attempting to list users -> 403
    resp_list = client.get("/api/v1/users", headers=dev_headers)
    assert resp_list.status_code == 403

    # Developer attempting to create user -> 403
    resp_create = client.post(
        "/api/v1/users",
        headers=dev_headers,
        json={
            "username": "unauthorized_user",
            "email": "unauth@sqlshield.io",
            "password": "Password123!",
            "role": "analyst",
        },
    )
    assert resp_create.status_code == 403

    # Developer attempting to view audit logs -> 403
    resp_audit = client.get("/api/v1/audit-logs", headers=dev_headers)
    assert resp_audit.status_code == 403


def test_admin_self_protection_rules(client: TestClient) -> None:
    """Verify admin cannot accidentally lock themselves out by demotion or deactivation."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Get admin user ID
    me_resp = client.get("/api/v1/auth/me", headers=headers)
    admin_id = me_resp.json()["id"]

    # Attempt self-demotion
    demote_resp = client.patch(
        f"/api/v1/users/{admin_id}/roles",
        headers=headers,
        json={"role": "analyst"},
    )
    assert demote_resp.status_code == 400
    assert "cannot demote" in demote_resp.json()["detail"].lower()

    # Attempt self-deactivation
    deact_resp = client.patch(
        f"/api/v1/users/{admin_id}/status",
        headers=headers,
        json={"is_active": False},
    )
    assert deact_resp.status_code == 400
    assert "cannot deactivate" in deact_resp.json()["detail"].lower()


def test_idor_prevention(client: TestClient) -> None:
    """Verify a user cannot read another user's profile by ID."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)

    # Create User A (viewer)
    user_a_name = f"user_a_{uuid.uuid4().hex[:6]}"
    user_a_pass = "UserAPassword123!"
    resp_a = client.post(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "username": user_a_name,
            "email": f"{user_a_name}@sqlshield.io",
            "password": user_a_pass,
            "role": "viewer",
        },
    )
    user_a_id = resp_a.json()["id"]

    # Create User B (developer)
    user_b_name = f"user_b_{uuid.uuid4().hex[:6]}"
    user_b_pass = "UserBPassword123!"
    resp_b = client.post(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "username": user_b_name,
            "email": f"{user_b_name}@sqlshield.io",
            "password": user_b_pass,
            "role": "developer",
        },
    )
    user_b_id = resp_b.json()["id"]

    # User B logs in and attempts to access User A's profile
    token_b = get_token(client, user_b_name, user_b_pass)
    resp_idor = client.get(
        f"/api/v1/users/{user_a_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert resp_idor.status_code == 403
    assert "not authorized" in resp_idor.json()["detail"].lower()

    # User B can view their own profile
    resp_own = client.get(
        f"/api/v1/users/{user_b_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert resp_own.status_code == 200
    assert resp_own.json()["id"] == user_b_id


def test_rbac_detection_submit_permissions(client: TestClient) -> None:
    """Verify detection endpoint access distinctions across unauthenticated, viewer, and analyst callers (RBAC-P9-001)."""
    admin_token = get_token(client, settings.DEFAULT_ADMIN_USERNAME, settings.DEFAULT_ADMIN_PASSWORD)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. Provision a viewer user
    viewer_uname = f"viewer_{uuid.uuid4().hex[:6]}"
    viewer_pass = "ViewerSecurePass123!"
    client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "username": viewer_uname,
            "email": f"{viewer_uname}@sqlshield.io",
            "password": viewer_pass,
            "role": "viewer",
        },
    )
    viewer_token = get_token(client, viewer_uname, viewer_pass)
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    # 2. Provision an analyst user
    analyst_uname = f"analyst_{uuid.uuid4().hex[:6]}"
    analyst_pass = "AnalystSecurePass123!"
    client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "username": analyst_uname,
            "email": f"{analyst_uname}@sqlshield.io",
            "password": analyst_pass,
            "role": "analyst",
        },
    )
    analyst_token = get_token(client, analyst_uname, analyst_pass)
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    query_payload = {"query": "SELECT * FROM orders WHERE id = 42"}

    # Case A: Unauthenticated request (anonymous API gateway mode) -> 200 OK
    resp_anon = client.post("/api/v1/detect", json=query_payload)
    assert resp_anon.status_code == 200
    assert "decision" in resp_anon.json()

    # Case B: Authenticated Analyst (possesses 'detection:submit') -> 200 OK
    resp_analyst = client.post("/api/v1/detect", headers=analyst_headers, json=query_payload)
    assert resp_analyst.status_code == 200
    assert "decision" in resp_analyst.json()

    # Case C: Authenticated Viewer (lacks 'detection:submit', strictly read-only) -> 403 Forbidden
    resp_viewer = client.post("/api/v1/detect", headers=viewer_headers, json=query_payload)
    assert resp_viewer.status_code == 403
    assert "detection:submit" in resp_viewer.json()["detail"].lower()

    # Case D: Batch detection - Viewer -> 403 Forbidden
    batch_payload = {"queries": ["SELECT 1", "SELECT 2"]}
    resp_batch_viewer = client.post("/api/v1/detect/batch", headers=viewer_headers, json=batch_payload)
    assert resp_batch_viewer.status_code == 403
    assert "detection:submit" in resp_batch_viewer.json()["detail"].lower()

    # Case E: Batch detection - Analyst -> 200 OK
    resp_batch_analyst = client.post("/api/v1/detect/batch", headers=analyst_headers, json=batch_payload)
    assert resp_batch_analyst.status_code == 200
    assert resp_batch_analyst.json()["total_queries"] == 2
