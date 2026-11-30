"""Task 5B production access policy, scoped service credentials and rotation."""

import logging
import secrets
from datetime import timedelta
from uuid import uuid4

import pytest


@pytest.fixture
def service_keys():
    return [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]


@pytest.fixture
def access_policy(security_modules, monkeypatch, service_keys):
    from pydantic import SecretStr

    settings = security_modules.auth.settings
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(settings, "ALLOW_ANONYMOUS_DETECTION", False)
    monkeypatch.setattr(settings, "DETECTION_SERVICE_KEYS", [SecretStr(k) for k in service_keys])
    return settings


@pytest.fixture
def access_settings(security_modules, monkeypatch):
    from backend.app.core.config import Settings

    def make(**overrides):
        values = {
            "SECRET_KEY": secrets.token_urlsafe(40),
            "IP_HASH_SECRET": secrets.token_urlsafe(40),
            "POSTGRES_PASSWORD": secrets.token_urlsafe(24),
        }
        values.update(overrides)
        with monkeypatch.context() as environment:
            for name in Settings.model_fields:
                environment.delenv(name, raising=False)
            return Settings(_env_file=None, **values)

    return make


def assert_denied(response, service_stub, repositories, db_session, status=401):
    assert response.status_code == status
    if status == 401:
        assert response.headers["WWW-Authenticate"] == "Bearer"
    service_stub.detect.assert_not_called()
    service_stub.detect_batch.assert_not_called()
    repositories.history.persist_detection.assert_not_awaited()
    repositories.history.persist_batch.assert_not_awaited()
    db_session.__aenter__.assert_not_awaited()


@pytest.mark.parametrize("environment", ["production", "development", "demo", "testing"])
def test_anonymous_default_is_disabled(environment, access_settings):
    assert access_settings(ENVIRONMENT=environment).ALLOW_ANONYMOUS_DETECTION is False


@pytest.mark.parametrize("environment", ["production", " Production ", "staging", "unknown"])
def test_anonymous_opt_in_restricted(environment, access_settings):
    from backend.app.core.secret_policy import ConfigurationError

    with pytest.raises(ConfigurationError, match="Anonymous detection"):
        access_settings(ENVIRONMENT=environment, ALLOW_ANONYMOUS_DETECTION=True)


@pytest.mark.parametrize("environment", ["development", "demo", "testing"])
def test_local_opt_in_explicit(environment, access_settings):
    assert access_settings(ENVIRONMENT=environment, ALLOW_ANONYMOUS_DETECTION=True).ALLOW_ANONYMOUS_DETECTION


@pytest.mark.parametrize("case", ["short", "repeated", "whitespace", "oversized", "duplicate", "too-many", "jwt-key"])
def test_bad_service_configuration_rejected(case, access_settings, service_keys):
    from backend.app.core.secret_policy import ConfigurationError

    values = {
        "short": ["synthetic-short"],
        "repeated": ["A" * 43],
        "whitespace": [service_keys[0] + " "],
        "oversized": [service_keys[0] * 4],
        "duplicate": [service_keys[0]] * 2,
        "too-many": service_keys + [secrets.token_urlsafe(32)],
        "jwt-key": [service_keys[0]],
    }[case]
    extra = {"SECRET_KEY": service_keys[0]} if case == "jwt-key" else {}
    with pytest.raises(ConfigurationError) as caught:
        access_settings(DETECTION_SERVICE_KEYS=values, **extra)
    assert all(value not in str(caught.value) for value in values)


def test_service_settings_are_optional_and_redacted(access_settings, service_keys):
    assert access_settings(ENVIRONMENT="production").DETECTION_SERVICE_KEYS == []
    config = access_settings(ENVIRONMENT="production", DETECTION_SERVICE_KEYS=service_keys)
    assert len(config.DETECTION_SERVICE_KEYS) == 2
    for key in service_keys:
        assert key not in repr(config)
        assert key not in config.model_dump_json()


@pytest.mark.parametrize(
    "environment,opt_in,allowed",
    [
        ("production", False, False),
        ("production", True, False),
        ("development", False, False),
        ("development", True, True),
        ("demo", True, True),
    ],
)
def test_anonymous_policy(
    environment,
    opt_in,
    allowed,
    access_policy,
    detection_route,
    detection_results,
    client_factory,
    security_modules,
    service_stub,
    repositories,
    db_session,
):
    # Production True is defense-in-depth against accidental in-process mutation;
    # construction of such a configuration is separately rejected above.
    access_policy.ENVIRONMENT = environment
    access_policy.ALLOW_ANONYMOUS_DETECTION = opt_in
    path, payload, method = detection_route
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.post(path, json=payload)
    if not allowed:
        assert_denied(response, service_stub, repositories, db_session)
    else:
        assert response.status_code == 200
        assert response.json() == detection_results[method].model_dump(mode="json")
    db_session.execute.assert_not_awaited()


@pytest.mark.parametrize("environment", ["production", "development"])
@pytest.mark.parametrize("slot", [0, 1])
def test_service_access_and_attribution(
    environment,
    slot,
    access_policy,
    service_keys,
    detection_route,
    detection_results,
    client_factory,
    security_modules,
    service_stub,
    repositories,
    db_session,
    caplog,
):
    access_policy.ENVIRONMENT = environment
    path, payload, method = detection_route
    with caplog.at_level(logging.DEBUG):
        with client_factory(security_modules.main.api_v1_router) as client:
            response = client.post(path, json=payload, headers={"X-SQLShield-Service-Key": service_keys[slot]})
    assert response.status_code == 200
    assert response.json() == detection_results[method].model_dump(mode="json")
    getattr(service_stub, method).assert_called_once()
    if method == "detect":
        repositories.history.persist_detection.assert_awaited_once()
        record = repositories.history.persist_detection.call_args.kwargs
    else:
        repositories.history.persist_batch.assert_awaited_once()
        record = repositories.history.persist_batch.call_args.args[1][0]
    assert record["user_id"] is None
    assert record["input_type"] == "service_http_parameter"
    assert record["query_text"] == "SELECT 1"
    for key in service_keys:
        assert key not in response.text
        assert key not in str(response.headers)
        assert key not in caplog.text
        assert key not in repr(record)
    db_session.execute.assert_not_awaited()


@pytest.mark.parametrize("opt_in", [False, True])
@pytest.mark.parametrize(
    "case",
    [
        "wrong",
        "revoked",
        "empty",
        "oversized",
        "whitespace",
        "combined",
        "duplicate",
        "duplicate-empty",
        "conflict",
        "empty-authorization",
        "invalid-authorization",
        "basic",
        "expired",
    ],
)
def test_failed_credentials_never_downgrade(
    case,
    opt_in,
    access_policy,
    service_keys,
    detection_route,
    client_factory,
    security_modules,
    authenticate,
    service_stub,
    repositories,
    db_session,
):
    from backend.app.core.security import create_access_token

    access_policy.ALLOW_ANONYMOUS_DETECTION = opt_in
    key = service_keys[0]
    headers = {"X-SQLShield-Service-Key": key}
    if case == "revoked":
        access_policy.DETECTION_SERVICE_KEYS = []
    elif case in {"conflict", "empty-authorization", "invalid-authorization"}:
        auth = (
            authenticate("analyst")
            if case == "conflict"
            else {"Authorization": "" if case == "empty-authorization" else "Bearer invalid"}
        )
        headers.update(auth)
    elif case in {"duplicate", "duplicate-empty"}:
        headers = [("X-SQLShield-Service-Key", key), ("x-sqlshield-service-key", key if case == "duplicate" else "")]
    elif case == "basic":
        headers = {"Authorization": "Basic synthetic"}
    elif case == "expired":
        headers = {"Authorization": "Bearer " + create_access_token(uuid4(), "analyst", timedelta(minutes=-1))}
    else:
        headers = {
            "X-SQLShield-Service-Key": {
                "wrong": secrets.token_urlsafe(32),
                "empty": "",
                "oversized": key * 100,
                "whitespace": " " + key,
                "combined": key + ", " + service_keys[1],
            }[case]
        }
    path, payload, _ = detection_route
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.post(path, json=payload, headers=headers)
    assert_denied(response, service_stub, repositories, db_session)
    db_session.execute.assert_not_awaited()


@pytest.mark.parametrize("role", ["admin", "analyst", "ml_engineer", "developer", "viewer"])
def test_production_jwt_rbac_and_attribution(
    role,
    access_policy,
    detection_route,
    detection_results,
    client_factory,
    security_modules,
    authenticate,
    service_stub,
    repositories,
    db_session,
):
    access_policy.ENVIRONMENT = "production"
    headers = authenticate(role)
    user = db_session.execute.return_value.scalar_one_or_none()
    path, payload, method = detection_route
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.post(path, json=payload, headers=headers)
    if role == "viewer":
        assert_denied(response, service_stub, repositories, db_session, status=403)
    else:
        assert response.status_code == 200
        assert response.json() == detection_results[method].model_dump(mode="json")
        record = (
            repositories.history.persist_detection.call_args.kwargs
            if method == "detect"
            else repositories.history.persist_batch.call_args.args[1][0]
        )
        assert record["user_id"] == user.id
        assert record["input_type"] == "http_parameter"


@pytest.mark.parametrize("jwt_too", [False, True])
@pytest.mark.parametrize(
    "method,path,payload",
    [
        ("POST", "/api/v1/explain", {"query": "SELECT 1"}),
        ("GET", "/api/v1/users", None),
        ("GET", "/api/v1/history", None),
        ("GET", "/api/v1/models", None),
        ("GET", "/api/v1/rules", None),
        ("GET", "/api/v1/auth/me", None),
    ],
)
def test_service_credentials_cannot_cross_api_boundary(
    method,
    path,
    payload,
    jwt_too,
    access_policy,
    service_keys,
    client_factory,
    security_modules,
    authenticate,
    service_stub,
    repositories,
    db_session,
):
    headers = {"X-SQLShield-Service-Key": service_keys[0]}
    if jwt_too:
        headers.update(authenticate("admin"))
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.request(method, path, json=payload, headers=headers)
    assert_denied(response, service_stub, repositories, db_session)
    service_stub.explain.assert_not_called()
    service_stub.get_models.assert_not_called()
    service_stub.get_rules.assert_not_called()
    db_session.execute.assert_not_awaited()
    for repo in vars(repositories).values():
        for stub in vars(repo).values():
            stub.assert_not_awaited()


def test_rotation_and_revocation(
    access_policy, service_keys, detection_route, detection_results, client_factory, security_modules
):
    from pydantic import SecretStr

    path, payload, _ = detection_route
    with client_factory(security_modules.main.api_v1_router) as client:
        for key in service_keys:
            assert client.post(path, json=payload, headers={"X-SQLShield-Service-Key": key}).status_code == 200
        access_policy.DETECTION_SERVICE_KEYS = [SecretStr(service_keys[1])]
        assert client.post(path, json=payload, headers={"X-SQLShield-Service-Key": service_keys[0]}).status_code == 401
        assert client.post(path, json=payload, headers={"X-SQLShield-Service-Key": service_keys[1]}).status_code == 200
        access_policy.DETECTION_SERVICE_KEYS = []
        assert client.post(path, json=payload, headers={"X-SQLShield-Service-Key": service_keys[1]}).status_code == 401


@pytest.mark.parametrize("caller", ["service", "anonymous"])
def test_validation_and_rate_limits_remain(
    caller,
    access_policy,
    service_keys,
    detection_route,
    detection_results,
    app_factory,
    security_modules,
    service_stub,
    repositories,
    db_session,
    caplog,
):
    from fastapi.testclient import TestClient

    from backend.app.core.middleware import RateLimitMiddleware

    access_policy.ALLOW_ANONYMOUS_DETECTION = caller == "anonymous"
    headers = {"X-SQLShield-Service-Key": service_keys[0]} if caller == "service" else {}
    path, payload, method = detection_route
    app = app_factory(security_modules.main.api_v1_router)
    app.add_middleware(RateLimitMiddleware, requests_per_minute=2)
    with TestClient(app) as client:
        invalid = {"query": [service_keys[0]]} if method == "detect" else {"queries": []}
        response = client.post(path, json=invalid, headers=headers)
        assert response.status_code == 422
        assert_denied(response, service_stub, repositories, db_session, status=422)
        assert service_keys[0] not in response.text
        assert service_keys[0] not in caplog.text
        assert client.post(path, json=payload, headers=headers).status_code == 200
        getattr(service_stub, method).reset_mock()
        response = client.post(path, json=payload, headers=headers)
        assert response.status_code == 429
        getattr(service_stub, method).assert_not_called()
