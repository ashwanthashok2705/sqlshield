"""Authentication and Token Management Integration Tests."""

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import settings
from backend.app.core.security import decode_access_token


def test_login_success(client: TestClient) -> None:
    """Verify administrator login produces valid JWT access token and refresh token."""
    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60

    # Verify decoded token claims
    payload = decode_access_token(data["access_token"])
    assert payload["role"] == "admin"
    assert "sub" in payload


def test_login_invalid_password(client: TestClient) -> None:
    """Verify login failure with incorrect password returns 401."""
    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": "WrongPassword123!",
        },
    )
    assert response.status_code == 401
    assert "Incorrect username or password" in response.json()["detail"]


def test_login_nonexistent_user(client: TestClient) -> None:
    """Verify login failure with unknown user returns 401."""
    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "nonexistent_user_999",
            "password": "AnyPassword123!",
        },
    )
    assert response.status_code == 401


def test_get_current_user_profile(client: TestClient) -> None:
    """Verify GET /api/v1/auth/me returns profile for authenticated user."""
    # Obtain token
    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    token = login_resp.json()["access_token"]

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    profile = response.json()
    assert profile["username"] == settings.DEFAULT_ADMIN_USERNAME
    assert profile["role"] == "admin"
    assert profile["is_active"] is True
    assert "password" not in profile
    assert "password_hash" not in profile


def test_get_profile_unauthorized(client: TestClient) -> None:
    """Verify GET /api/v1/auth/me rejects requests without valid credentials."""
    # No header
    resp1 = client.get("/api/v1/auth/me")
    assert resp1.status_code == 401

    # Invalid token
    resp2 = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer invalid.jwt.token"},
    )
    assert resp2.status_code == 401


def test_refresh_token_rotation(client: TestClient) -> None:
    """Verify refresh token exchange issues a new token pair and revokes the old token."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    original_refresh = login_resp.json()["refresh_token"]

    # Exchange refresh token
    refresh_resp = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": original_refresh},
    )
    assert refresh_resp.status_code == 200
    data = refresh_resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    new_refresh = data["refresh_token"]
    assert new_refresh != original_refresh

    # Attempting to reuse original revoked refresh token must be rejected
    reuse_resp = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": original_refresh},
    )
    assert reuse_resp.status_code == 401
    assert "revoked" in reuse_resp.json()["detail"].lower()


def test_logout_revocation(client: TestClient) -> None:
    """Verify logging out revokes refresh token and terminates session."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    token = login_resp.json()["access_token"]
    refresh_tok = login_resp.json()["refresh_token"]

    # Logout
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
        json={"refresh_token": refresh_tok},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["detail"] == "Successfully logged out"

    # Refresh should now fail
    subsequent_refresh = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_tok},
    )
    assert subsequent_refresh.status_code == 401
