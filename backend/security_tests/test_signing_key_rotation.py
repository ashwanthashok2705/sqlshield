"""Real JWT/auth behavior across synthetic key changes; guarded I/O and mock repositories."""

import secrets
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from jose import JWTError


@pytest.fixture
def rotation(security_modules, db_session, repositories, user_factory, monkeypatch):
    from backend.app.core import security

    old, new = secrets.token_urlsafe(48), secrets.token_urlsafe(48)
    user = user_factory("admin")
    user.email = "rotation@example.com"
    user.created_at = datetime.now(UTC)
    db_session.execute.side_effect = None
    db_session.execute.return_value = SimpleNamespace(scalar_one_or_none=lambda: user)
    for name in ("get_by_id", "get_by_identifier"):
        stub = getattr(repositories.user, name)
        stub.side_effect = None
        stub.return_value = user
    for name in ("rotate_refresh_token_atomic", "revoke_all_user_tokens", "update_last_login", "store_refresh_token"):
        stub = getattr(repositories.user, name)
        stub.side_effect = None
        stub.return_value = None
    repositories.audit.record_event.side_effect = None
    repositories.audit.record_event.return_value = None
    monkeypatch.setattr(security.settings, "SECRET_KEY", old)
    monkeypatch.setattr(security.settings, "AUTH_SESSION_NOT_BEFORE", 0)
    before = security.create_access_token(user.id, user.role)
    monkeypatch.setattr(security.settings, "SECRET_KEY", new)
    after = security.create_access_token(user.id, user.role)
    return SimpleNamespace(security=security, old=old, new=new, before=before, after=after, user=user)


@pytest.mark.parametrize("algorithm", ["HS256", "HS384", "HS512"])
def test_hard_rotation_rejects_old_key_without_fallback(rotation, algorithm, monkeypatch):
    security = rotation.security
    monkeypatch.setattr(security.settings, "ALGORITHM", algorithm)
    monkeypatch.setattr(security.settings, "SECRET_KEY", rotation.old)
    old = security.create_access_token(rotation.user.id, "admin")
    monkeypatch.setattr(security.settings, "SECRET_KEY", rotation.new)
    new = security.create_access_token(rotation.user.id, "admin")
    with pytest.raises(JWTError):
        security.decode_access_token(old)
    assert security.decode_access_token(new)["sub"] == str(rotation.user.id)


def test_current_user_api_rejects_old_accepts_new(rotation, client_factory, security_modules):
    with client_factory(security_modules.auth_routes.router) as client:
        assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + rotation.before}).status_code == 401
        response = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + rotation.after})
    assert response.status_code == 200
    assert response.json()["id"] == str(rotation.user.id)


def test_new_key_does_not_bypass_expiry(rotation, client_factory, security_modules):
    expired = rotation.security.create_access_token(rotation.user.id, "admin", timedelta(seconds=-60))
    with client_factory(security_modules.auth_routes.router) as client:
        assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + expired}).status_code == 401
    payload = rotation.security.decode_access_token(rotation.after)
    assert payload["exp"] - payload["iat"] == rotation.security.settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60


def test_rolling_back_signing_key_reenables_old_tokens(rotation, monkeypatch):
    # Demonstrates why image rollback MUST retain the approved new key, not restore
    # a compromised key. This mutation is confined to the synthetic fixture.
    monkeypatch.setattr(rotation.security.settings, "SECRET_KEY", rotation.old)
    assert rotation.security.decode_access_token(rotation.before)["sub"] == str(rotation.user.id)
    with pytest.raises(JWTError):
        rotation.security.decode_access_token(rotation.after)


@pytest.mark.parametrize("state", ["valid", "expired", "revoked", "inactive"])
def test_opaque_refresh_sessions_survive_key_rotation_unless_independently_invalid(
    rotation,
    state,
    client_factory,
    security_modules,
    repositories,
):
    token = rotation.security.generate_refresh_token()
    record = SimpleNamespace(
        user_id=rotation.user.id,
        is_revoked=state == "revoked",
        expires_at=datetime.now(UTC) + timedelta(days=-1 if state == "expired" else 1),
    )
    rotation.user.is_active = state != "inactive"
    repositories.user.get_refresh_token.side_effect = None
    repositories.user.get_refresh_token.return_value = record
    with client_factory(security_modules.auth_routes.router) as client:
        response = client.post("/api/v1/auth/refresh", json={"refresh_token": token})
    assert response.status_code == (200 if state == "valid" else 401)
    if state == "valid":
        assert rotation.security.decode_access_token(response.json()["access_token"])["sub"] == str(rotation.user.id)
        assert response.json()["refresh_token"] != token
        repositories.user.rotate_refresh_token_atomic.assert_awaited_once()
    else:
        repositories.user.rotate_refresh_token_atomic.assert_not_awaited()
    assert repositories.user.get_refresh_token.call_args.kwargs["for_update"] is True


def test_new_signature_does_not_promote_database_role(rotation, client_factory, security_modules, service_stub):
    rotation.user.role = "viewer"
    forged_role_claim = rotation.security.create_access_token(rotation.user.id, "admin")
    with client_factory(security_modules.explain.router) as client:
        response = client.post(
            "/api/v1/explain", json={"query": "SELECT 1"}, headers={"Authorization": "Bearer " + forged_role_claim}
        )
    assert response.status_code == 403
    service_stub.explain.assert_not_called()


def test_key_change_preserves_ip_hashing_password_field_and_opaque_token_hash(rotation, monkeypatch):
    security = rotation.security
    before = (security.hash_ip("192.0.2.1"), security.hash_token("SYNTHETIC_OPAQUE"), rotation.user.password_hash)
    monkeypatch.setattr(security.settings, "SECRET_KEY", secrets.token_urlsafe(48))
    assert (
        security.hash_ip("192.0.2.1"),
        security.hash_token("SYNTHETIC_OPAQUE"),
        rotation.user.password_hash,
    ) == before


def test_admin_can_reauthenticate_after_synthetic_rotation(
    rotation,
    client_factory,
    security_modules,
    repositories,
    monkeypatch,
):
    # Keep the credential verification seam synthetic; actual JWT issuance, user
    # activity checks, token storage and audit-call contracts remain exercised.
    monkeypatch.setattr(security_modules.auth_routes, "verify_password", lambda **kwargs: True)
    with client_factory(security_modules.auth_routes.router) as client:
        response = client.post(
            "/api/v1/auth/login", json={"username": "rotation-admin", "password": "SyntheticOnly123!"}
        )
    assert response.status_code == 200
    assert rotation.security.decode_access_token(response.json()["access_token"])["sub"] == str(rotation.user.id)
    repositories.user.store_refresh_token.assert_awaited_once()
    repositories.audit.record_event.assert_awaited_once()


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_session_cutoff_on_access_tokens(rotation, monkeypatch, offset):
    from jose import jwt

    now = int(datetime.now(UTC).timestamp())
    monkeypatch.setattr(rotation.security.settings, "AUTH_SESSION_NOT_BEFORE", now)
    token = jwt.encode(
        {"sub": str(rotation.user.id), "role": "admin", "iat": now + offset, "exp": now + 600, "type": "access"},
        rotation.new,
        algorithm=rotation.security.settings.ALGORITHM,
    )
    if offset < 0:
        with pytest.raises(JWTError):
            rotation.security.decode_access_token(token)
    else:
        assert rotation.security.decode_access_token(token)["sub"] == str(rotation.user.id)


@pytest.mark.parametrize("created", ["old", "at_cutoff", "new", "missing", "naive", "future", "invalid"])
def test_incident_cutoff_requires_refresh_reauthentication_without_writes(
    rotation, monkeypatch, created, repositories, client_factory, security_modules, db_session, caplog
):
    now = datetime.now(UTC)
    cutoff = int(now.timestamp()) - 10
    monkeypatch.setattr(rotation.security.settings, "AUTH_SESSION_NOT_BEFORE", cutoff)
    record = SimpleNamespace(user_id=rotation.user.id, is_revoked=False, expires_at=now + timedelta(days=1))
    if created != "missing":
        record.created_at = {
            "old": datetime.fromtimestamp(cutoff - 1, UTC),
            "at_cutoff": datetime.fromtimestamp(cutoff, UTC),
            "new": now,
            "naive": now.replace(tzinfo=None),
            "future": now + timedelta(days=1),
            "invalid": "SYNTHETIC_PRIVATE_TIMESTAMP",
        }[created]
    repositories.user.get_refresh_token.side_effect = None
    repositories.user.get_refresh_token.return_value = record
    with client_factory(security_modules.auth_routes.router) as client:
        response = client.post("/api/v1/auth/refresh", json={"refresh_token": "SYNTHETIC_PRIVATE_REFRESH"})
    assert response.status_code == (200 if created in {"at_cutoff", "new"} else 401)
    if response.status_code == 401:
        repositories.user.rotate_refresh_token_atomic.assert_not_awaited()
        repositories.user.revoke_all_user_tokens.assert_not_awaited()
        repositories.audit.record_event.assert_not_awaited()
        db_session.commit.assert_not_awaited()
        assert "SYNTHETIC_PRIVATE" not in response.text + caplog.text
    else:
        repositories.user.rotate_refresh_token_atomic.assert_awaited_once()
    assert repositories.user.get_refresh_token.call_args.kwargs["for_update"] is True


def test_real_password_admin_login_after_incident_cutoff(
    rotation, monkeypatch, client_factory, security_modules, repositories
):
    password = "Synthetic-Rotation-Only-123!"
    rotation.user.password_hash = rotation.security.get_password_hash(password)
    original_hash = rotation.user.password_hash
    monkeypatch.setattr(rotation.security.settings, "AUTH_SESSION_NOT_BEFORE", int(datetime.now(UTC).timestamp()) - 1)
    with client_factory(security_modules.auth_routes.router) as client:
        response = client.post("/api/v1/auth/login", json={"username": "synthetic-admin", "password": password})
    assert response.status_code == 200
    assert rotation.security.decode_access_token(response.json()["access_token"])["sub"] == str(rotation.user.id)
    assert rotation.user.password_hash == original_hash
    repositories.user.store_refresh_token.assert_awaited_once()


def test_compromised_signing_key_can_impersonate_actual_admin_until_rotation(
    rotation, monkeypatch, client_factory, security_modules
):
    # Synthetic compromised key/UUID, never the deployed key or a live account.
    from jose import jwt

    now = int(datetime.now(UTC).timestamp())
    attacker_token = jwt.encode(
        {"sub": str(rotation.user.id), "role": "viewer", "iat": now, "exp": now + 600, "type": "access"},
        rotation.old,
        algorithm=rotation.security.settings.ALGORITHM,
    )
    monkeypatch.setattr(rotation.security.settings, "SECRET_KEY", rotation.old)
    with client_factory(security_modules.auth_routes.router) as client:
        assert (
            client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + attacker_token}).json()["role"]
            == "admin"
        )
        monkeypatch.setattr(rotation.security.settings, "SECRET_KEY", rotation.new)
        assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + attacker_token}).status_code == 401
