"""Phase 16 adversarial boundaries. Real auth, stub DB/ML, no live services."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from jose import jwt


@pytest.mark.parametrize("path", ["/auth/me", "/monitoring/summary", "/explain", "/detect"])
@pytest.mark.parametrize("case", ["duplicate", "combined", "oversized", "basic", "empty"])
def test_shared_credential_boundary(security_modules, client_factory, authenticate, db_session, path, case):
    valid = authenticate("admin")["Authorization"]
    headers = {
        "duplicate": [("Authorization", valid), ("Authorization", "Bearer synthetic")],
        "combined": {"Authorization": valid + ", Bearer synthetic"},
        "oversized": {"Authorization": "Bearer " + "SYNTHETIC_PRIVATE" * 300},
        "basic": {"Authorization": "Basic synthetic"},
        "empty": {"Authorization": "Bearer "},
    }[case]
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.request(
            "POST" if path in {"/detect", "/explain"} else "GET",
            "/api/v1" + path,
            headers=headers,
            json={"query": "fixture"},
        )
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert "SYNTHETIC_PRIVATE" not in response.text
    db_session.execute.assert_not_awaited()


@pytest.mark.parametrize(
    "claim,value",
    [
        ("exp", None),
        ("exp", [1]),
        ("exp", True),
        ("exp", "4102444800"),
        ("iat", None),
        ("iat", True),
        ("iat", 4102444800),
        ("sub", None),
        ("sub", []),
        ("sub", 1),
        ("sub", {"id": "private"}),
        ("type", "refresh"),
        ("aud", "unconfigured-audience"),
    ],
)
@pytest.mark.parametrize("path", ["/auth/me", "/detect"])
def test_malformed_signed_claims_fail_closed(
    security_modules, client_factory, authenticate, db_session, path, claim, value
):
    from backend.app.core.config import settings

    authenticate("admin")
    claims = {
        "sub": str(uuid4()),
        "role": "admin",
        "iat": int(datetime.now(UTC).timestamp()),
        "exp": 4102444800,
        "type": "access",
    }
    if value is None:
        claims.pop(claim)
    else:
        claims[claim] = value
    token = jwt.encode(claims, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.request(
            "POST" if path == "/detect" else "GET",
            "/api/v1" + path,
            json={"query": "fixture"},
            headers={"Authorization": "Bearer " + token},
        )
    assert response.status_code == 401
    db_session.execute.assert_not_awaited()


@pytest.mark.parametrize("case", ["wrong_signature", "wrong_algorithm", "tampered"])
def test_jwt_signature_and_algorithm_allowlist(security_modules, client_factory, case):
    from backend.app.core.config import settings

    claims = {
        "sub": str(uuid4()),
        "role": "admin",
        "iat": int(datetime.now(UTC).timestamp()),
        "exp": 4102444800,
        "type": "access",
    }
    token = jwt.encode(
        claims,
        "synthetic-wrong-signing-key" if case == "wrong_signature" else settings.SECRET_KEY,
        algorithm="HS512" if case == "wrong_algorithm" else settings.ALGORITHM,
    )
    if case == "tampered":
        parts = token.split(".")
        parts[1] = parts[1][:-2] + "aa"
        token = ".".join(parts)
    with client_factory(security_modules.auth_routes.router) as client:
        assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token}).status_code == 401


@pytest.mark.parametrize(
    "path,method", [("/monitoring/summary", "GET"), ("/users", "GET"), ("/explain", "POST"), ("/detect", "POST")]
)
def test_current_database_role_overrides_admin_claim(
    security_modules, authenticate, client_factory, db_session, path, method
):
    from backend.app.core.security import create_access_token

    authenticate("viewer")
    user = db_session.execute.return_value.scalar_one_or_none()
    token = create_access_token(user.id, "admin")
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.request(
            method, "/api/v1" + path, headers={"Authorization": "Bearer " + token}, json={"query": "fixture"}
        )
    assert response.status_code == 403


def test_history_object_ownership(security_modules, authenticate, client_factory, repositories):
    repositories.history.get_by_id.side_effect = None
    repositories.history.get_by_id.return_value = SimpleNamespace(id=uuid4(), user_id=uuid4())
    with client_factory(security_modules.main.api_v1_router) as client:
        result = client.get("/api/v1/history/" + str(uuid4()), headers=authenticate("developer"))
    assert result.status_code == 403


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/auth/me"),
        ("GET", "/users"),
        ("GET", "/history"),
        ("GET", "/audit-logs"),
        ("GET", "/monitoring/summary"),
        ("PUT", "/monitoring/alerts/rules"),
        ("POST", "/monitoring/gateway-events"),
        ("POST", "/explain"),
    ],
)
def test_service_key_never_grants_operator_access(security_modules, client_factory, method, path):
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.request(
            method,
            "/api/v1" + path,
            headers={"X-SQLShield-Service-Key": "SYNTHETIC_SERVICE_key_012345678901234567890123456"},
            json={},
        )
    assert response.status_code == 401


@pytest.mark.parametrize(
    "path,payload,status",
    [
        ("/auth/login", b"x" * 65537, 413),
        ("/auth/refresh", b'{"refresh_token":"' + b"x" * 129 + b'"}', 422),
        ("/detect", b'{"metadata":' + b"[" * 33 + b"0" + b"]" * 33 + b"}", 413),
        ("/detect/batch", b"x" * (6 * 1024 * 1024 + 1), 413),
    ],
    ids=["login-body", "refresh-length", "nesting", "batch-body"],
)
def test_actual_body_limits_before_json(security_modules, app_factory, path, payload, status):
    from fastapi.testclient import TestClient

    from backend.app.core.monitoring_boundary import MonitoringBodyLimitMiddleware

    app = app_factory(security_modules.main.api_v1_router)
    app.add_middleware(MonitoringBodyLimitMiddleware)
    with TestClient(app) as client:
        result = client.post("/api/v1" + path, content=payload, headers={"Content-Type": "application/json"})
    assert result.status_code == status


def test_chunked_body_limit(security_modules):
    from backend.app.core.monitoring_boundary import MonitoringBodyLimitMiddleware

    async def run(chunks, expected):
        messages, called = [], []
        iterator = iter(chunks)

        async def receive():
            return {"type": "http.request", "body": next(iterator), "more_body": True}

        async def send(message):
            messages.append(message)

        async def application(scope, receive, send):
            called.append(1)

        await MonitoringBodyLimitMiddleware(application)(
            {"type": "http", "method": "POST", "path": "/api/v1/detect", "headers": []}, receive, send
        )
        assert messages[0]["status"] == expected and not called

    asyncio.run(run([b"x" * 40000, b"x" * 40000], 413))


def test_quoted_sql_delimiters_and_disconnect(security_modules):
    import json

    from backend.app.core.monitoring_boundary import MonitoringBodyLimitMiddleware

    async def run():
        body = json.dumps({"query": "[" * 100 + '"\\' + "]" * 100}).encode()
        parts = iter(
            [
                {"type": "http.request", "body": body[:20], "more_body": True},
                {"type": "http.request", "body": body[20:], "more_body": False},
            ]
        )
        received = []

        async def receive():
            return next(parts)

        async def send(_):
            pytest.fail("Valid bounded input must pass")

        async def app(scope, receive, send):
            received.append((await receive())["body"])

        boundary = MonitoringBodyLimitMiddleware(app)
        scope = {"type": "http", "method": "POST", "path": "/api/v1/detect", "headers": []}
        await boundary(scope, receive, send)
        assert received == [body]
        received.clear()

        async def disconnect():
            return {"type": "http.disconnect"}

        await boundary(scope, disconnect, send)
        assert not received

    asyncio.run(run())


@pytest.mark.parametrize("encoding", ["gzip", "br"])
def test_encoded_body_rejected(security_modules, app_factory, encoding):
    from fastapi.testclient import TestClient

    from backend.app.core.monitoring_boundary import MonitoringBodyLimitMiddleware

    app = app_factory(security_modules.auth_routes.router)
    app.add_middleware(MonitoringBodyLimitMiddleware)
    with TestClient(app) as client:
        assert (
            client.post("/api/v1/auth/login", content=b"{}", headers={"Content-Encoding": encoding}).status_code == 415
        )


def test_auth_responses_not_cached_and_security_headers(security_modules, client_factory):
    with client_factory(security_modules.auth_routes.router) as client:
        response = client.get("/api/v1/auth/me")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_frontend_no_dynamic_html_or_embedded_service_keys():
    root = Path(__file__).resolve().parents[2] / "frontend/src"
    for path in root.rglob("*"):
        if path.suffix in {".ts", ".tsx"} and "__tests__" not in path.parts:
            source = path.read_text(encoding="utf-8")
            # Comments may explain why the API is prohibited; inspect actual use.
            assert "dangerouslySetInnerHTML=" not in source
            assert "X-SQLShield-Service-Key" not in source


@pytest.mark.parametrize(
    "role,status", [("admin", 200), ("analyst", 403), ("developer", 403), ("viewer", 403), ("ml_engineer", 403)]
)
def test_user_management_roles(security_modules, client_factory, authenticate, repositories, role, status):
    repositories.user.list_users.side_effect = None
    repositories.user.list_users.return_value = ([], 0)
    with client_factory(security_modules.main.api_v1_router) as client:
        assert client.get("/api/v1/users", headers=authenticate(role)).status_code == status
    if status == 403:
        repositories.user.list_users.assert_not_called()


@pytest.mark.parametrize("method", ["GET", "PATCH"])
def test_cross_user_profile_access_denied(security_modules, client_factory, authenticate, repositories, method):
    with client_factory(security_modules.main.api_v1_router) as client:
        result = client.request(
            method, "/api/v1/users/" + str(uuid4()), headers=authenticate("developer"), json={"full_name": "fixture"}
        )
    assert result.status_code == 403
    repositories.user.get_by_id.assert_not_called()


def test_mass_assignment_does_not_change_role():
    from backend.app.schemas.user import UserUpdateRequest

    parsed = UserUpdateRequest.model_validate(
        {"full_name": "fixture", "role": "admin", "is_active": True, "password_hash": "SYNTHETIC_PRIVATE"}
    )
    assert parsed.model_dump(exclude_unset=True) == {"full_name": "fixture"}


def test_password_verification_admission_denies_without_hashing(
    security_modules, client_factory, repositories, user_factory, monkeypatch
):
    from backend.app.core.workload import Workload

    repositories.user.get_by_identifier.side_effect = None
    repositories.user.get_by_identifier.return_value = user_factory("analyst")
    gate = Workload(1)
    gate.closed = True
    monkeypatch.setattr(security_modules.auth_routes, "password_workload", gate)

    def forbidden(**kwargs):
        pytest.fail("Hashing must not run after capacity denial")

    monkeypatch.setattr(security_modules.auth_routes, "verify_password", forbidden)
    with client_factory(security_modules.auth_routes.router) as client:
        result = client.post("/api/v1/auth/login", json={"username": "fixture", "password": "SYNTHETIC_PRIVATE"})
    assert result.status_code == 503
    repositories.user.store_refresh_token.assert_not_called()


def test_password_verification_runs_off_event_loop(
    security_modules, client_factory, repositories, user_factory, monkeypatch
):
    from backend.app.core.workload import Workload

    repositories.user.get_by_identifier.side_effect = None
    repositories.user.get_by_identifier.return_value = user_factory("analyst")
    repositories.audit.record_event.side_effect = None
    repositories.audit.record_event.return_value = None
    monkeypatch.setattr(security_modules.auth_routes, "password_workload", Workload(1))

    def verify(**kwargs):
        with pytest.raises(RuntimeError):
            asyncio.get_running_loop()
        return False

    monkeypatch.setattr(security_modules.auth_routes, "verify_password", verify)
    with client_factory(security_modules.auth_routes.router) as client:
        assert (
            client.post("/api/v1/auth/login", json={"username": "fixture", "password": "SYNTHETIC_PRIVATE"}).status_code
            == 401
        )
