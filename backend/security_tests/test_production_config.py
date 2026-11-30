# Publication review: URI literals below are non-live validation fixtures; never deployment credentials.
"""R1 configuration/bootstrap regressions; all credentials and DB results are synthetic."""

import asyncio
import importlib
import logging
import secrets
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def settings_factory(security_modules, monkeypatch):
    from backend.app.core.config import Settings

    def make(**overrides):
        with monkeypatch.context() as environment:
            for name in Settings.model_fields:
                environment.delenv(name, raising=False)
            return Settings(_env_file=None, **overrides)

    return make


@pytest.fixture
def production_values():
    return {
        "ENVIRONMENT": "production",
        "SECRET_KEY": secrets.token_urlsafe(40),
        "IP_HASH_SECRET": secrets.token_urlsafe(40),
        "POSTGRES_PASSWORD": secrets.token_urlsafe(24),
    }


@pytest.mark.parametrize("name", ["SECRET_KEY", "IP_HASH_SECRET", "POSTGRES_PASSWORD"])
def test_missing_production_secret(name, settings_factory, production_values):
    from backend.app.core.secret_policy import ConfigurationError

    production_values.pop(name)
    with pytest.raises(ConfigurationError):
        settings_factory(**production_values)


@pytest.mark.parametrize("name", ["SECRET_KEY", "IP_HASH_SECRET", "POSTGRES_PASSWORD", "DEFAULT_ADMIN_PASSWORD"])
@pytest.mark.parametrize(
    "bad", ["", " " * 64, "\t\n", "short", "a" * 64], ids=["empty", "spaces", "control", "short", "repeated"]
)
def test_unsafe_secret_rejected(name, bad, settings_factory, production_values):
    from backend.app.core.secret_policy import ConfigurationError

    production_values[name] = bad
    if name == "DEFAULT_ADMIN_PASSWORD":
        production_values["BOOTSTRAP_ADMIN"] = True
    with pytest.raises(ConfigurationError):
        settings_factory(**production_values)


@pytest.mark.parametrize("name", ["SECRET_KEY", "IP_HASH_SECRET", "POSTGRES_PASSWORD", "DEFAULT_ADMIN_PASSWORD"])
def test_shipped_development_values_rejected(name, settings_factory, production_values):
    from backend.app.core.config import Settings
    from backend.app.core.secret_policy import ConfigurationError

    production_values[name] = Settings.model_fields[name].default
    if name == "DEFAULT_ADMIN_PASSWORD":
        production_values["BOOTSTRAP_ADMIN"] = True
    with pytest.raises(ConfigurationError):
        settings_factory(**production_values)


def test_explicit_secrets_and_bootstrap_policy(settings_factory, production_values):
    settings = settings_factory(**production_values)
    assert not settings.bootstrap_admin_enabled
    assert settings.BOOTSTRAP_ADMIN is None
    for value in production_values.values():
        if value != "production":
            assert value not in repr(settings)
    from backend.app.core.secret_policy import ConfigurationError

    with pytest.raises(ConfigurationError):
        settings_factory(**production_values, BOOTSTRAP_ADMIN=True)
    approved = settings_factory(
        **production_values, BOOTSTRAP_ADMIN=True, DEFAULT_ADMIN_PASSWORD=secrets.token_urlsafe(24)
    )
    assert approved.bootstrap_admin_enabled


@pytest.mark.parametrize("name", ["DATABASE_URL", "ASYNC_DATABASE_URL"])
def test_url_passwords_cannot_bypass_policy(name, settings_factory, production_values):
    from backend.app.core.secret_policy import ConfigurationError

    for url in (
        "postgresql://isolated@database.invalid/test",
        "postgresql://isolated:short@database.invalid/test",
        "invalid",
    ):
        with pytest.raises(ConfigurationError):
            settings_factory(**production_values, **{name: url})


def test_explicit_url_credentials_and_escaping(settings_factory, production_values):
    from sqlalchemy.engine import make_url

    password = secrets.token_urlsafe(24) + "@:/#%"
    settings = settings_factory(**{**production_values, "POSTGRES_PASSWORD": password})
    assert make_url(settings.sync_database_url).password == password
    assert make_url(settings.async_database_url).password == password
    values = {key: value for key, value in production_values.items() if key != "POSTGRES_PASSWORD"}
    configured = settings_factory(**values, DATABASE_URL=settings.sync_database_url)
    assert configured.bootstrap_admin_enabled is False


def test_development_defaults_preserved(settings_factory):
    settings = settings_factory(ENVIRONMENT="development")
    assert settings.bootstrap_admin_enabled
    assert not settings_factory(ENVIRONMENT="development", BOOTSTRAP_ADMIN=False).bootstrap_admin_enabled


def test_production_environment_cannot_bypass_checks_with_spaces(settings_factory):
    from backend.app.core.secret_policy import ConfigurationError

    with pytest.raises(ConfigurationError):
        settings_factory(ENVIRONMENT=" Production ")


def test_all_historical_default_fingerprints_are_denied(security_modules, monkeypatch):
    from backend.app.core import secret_policy

    assert len(secret_policy.KNOWN_DEFAULT_DIGESTS) >= 6
    for digest in secret_policy.KNOWN_DEFAULT_DIGESTS:
        monkeypatch.setattr(
            secret_policy.hashlib, "sha256", lambda data, digest=digest: SimpleNamespace(hexdigest=lambda: digest)
        )
        with pytest.raises(secret_policy.ConfigurationError):
            secret_policy.require_secret(
                "TEST_SECRET", "synthetic-policy-probe-0123456789abcdef", explicit=True, minimum=32
            )


@pytest.fixture
def bootstrap_module(security_modules, db_session):
    db_session.commit.side_effect = None
    # Avoid leaving the bootstrap module imported for the original smoke invariant.
    module = importlib.import_module("backend.app.db.init_db")
    yield module
    sys.modules.pop("backend.app.db.init_db", None)
    parent = sys.modules.get("backend.app.db")
    if parent is not None and hasattr(parent, "init_db"):
        delattr(parent, "init_db")


@pytest.mark.parametrize("existing", [0, 1])
def test_disabled_production_bootstrap_does_no_io(
    existing,
    bootstrap_module,
    settings_factory,
    production_values,
    db_session,
    repositories,
    monkeypatch,
):
    monkeypatch.setattr(bootstrap_module, "settings", settings_factory(**production_values))
    asyncio.run(bootstrap_module.init_db(db_session))
    db_session.execute.assert_not_awaited()
    repositories.user.create.assert_not_awaited()


@pytest.mark.parametrize("existing", [0, 1])
def test_explicit_bootstrap_respects_existing_users(
    existing,
    bootstrap_module,
    settings_factory,
    production_values,
    db_session,
    repositories,
    monkeypatch,
):
    configured = settings_factory(
        **production_values, BOOTSTRAP_ADMIN=True, DEFAULT_ADMIN_PASSWORD=secrets.token_urlsafe(24)
    )
    monkeypatch.setattr(bootstrap_module, "settings", configured)
    db_session.execute.side_effect = None
    db_session.execute.return_value = SimpleNamespace(scalar_one=lambda: existing)
    repositories.user.create.side_effect = None
    repositories.user.create.return_value = SimpleNamespace(id="stub-id", username="stub-user", role="admin")
    repositories.audit.record_event.side_effect = None
    repositories.audit.record_event.return_value = None
    asyncio.run(bootstrap_module.init_db(db_session))
    if existing:
        repositories.user.create.assert_not_awaited()
        repositories.audit.record_event.assert_not_awaited()
    else:
        repositories.user.create.assert_awaited_once()
        repositories.audit.record_event.assert_awaited_once()
    repositories.user.update.assert_not_awaited()


@pytest.mark.parametrize("environment,explicit", [("production", True), ("development", True), ("development", None)])
def test_bootstrap_failures_are_sanitized(
    environment,
    explicit,
    bootstrap_module,
    settings_factory,
    production_values,
    db_session,
    monkeypatch,
    caplog,
):
    marker = "R1_SYNTHETIC_PRIVATE"
    values = {
        **production_values,
        "ENVIRONMENT": environment,
        "BOOTSTRAP_ADMIN": explicit,
        "DEFAULT_ADMIN_PASSWORD": secrets.token_urlsafe(24),
    }
    monkeypatch.setattr(bootstrap_module, "settings", settings_factory(**values))
    db_session.execute.side_effect = RuntimeError(marker)
    with caplog.at_level(logging.WARNING):
        if explicit:
            with pytest.raises(bootstrap_module.BootstrapError) as error:
                asyncio.run(bootstrap_module.init_db(db_session))
            assert marker not in str(error.value)
        else:
            asyncio.run(bootstrap_module.init_db(db_session))
    assert marker not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


def test_configuration_failures_do_not_disclose_inputs(settings_factory, production_values, caplog):
    from backend.app.core.secret_policy import ConfigurationError

    marker = "R1_SYNTHETIC_PRIVATE"
    with pytest.raises(ConfigurationError) as error:
        settings_factory(**{**production_values, "SECRET_KEY": marker})
    assert marker not in str(error.value)
    assert marker not in caplog.text


@pytest.mark.parametrize("failure", ["factory", "query", "create", "audit", "cleanup"])
def test_each_explicit_bootstrap_failure_propagates_safely(
    failure,
    bootstrap_module,
    settings_factory,
    production_values,
    db_session,
    repositories,
    monkeypatch,
    caplog,
):
    marker = "R1_SYNTHETIC_PRIVATE"
    configured = settings_factory(
        **production_values, BOOTSTRAP_ADMIN=True, DEFAULT_ADMIN_PASSWORD=secrets.token_urlsafe(24)
    )
    monkeypatch.setattr(bootstrap_module, "settings", configured)
    monkeypatch.setattr(bootstrap_module, "AsyncSessionLocal", lambda: db_session)
    db_session.execute.side_effect = None
    db_session.execute.return_value = SimpleNamespace(scalar_one=lambda: 0)
    repositories.user.create.side_effect = None
    repositories.user.create.return_value = SimpleNamespace(id="stub-id", username="stub-user", role="admin")
    repositories.audit.record_event.side_effect = None
    repositories.audit.record_event.return_value = None
    operations = {
        "query": db_session.execute,
        "create": repositories.user.create,
        "audit": repositories.audit.record_event,
        "cleanup": db_session.close,
    }
    if failure == "factory":

        def broken_factory():
            raise RuntimeError(marker)

        monkeypatch.setattr(bootstrap_module, "AsyncSessionLocal", broken_factory)
    else:
        operations[failure].side_effect = RuntimeError(marker)
    with pytest.raises(bootstrap_module.BootstrapError) as error:
        asyncio.run(bootstrap_module.init_db())
    assert marker not in str(error.value)
    assert marker not in caplog.text
    if failure == "factory":
        db_session.close.assert_not_awaited()
    else:
        db_session.close.assert_awaited_once()


def test_configuration_error_response_is_safe(app_factory, caplog):
    from fastapi.testclient import TestClient

    from backend.app.core.secret_policy import ConfigurationError

    marker = "R1_SYNTHETIC_PRIVATE"
    app = app_factory()

    @app.get("/configuration-error-probe")
    async def probe():
        raise ConfigurationError(marker)

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/configuration-error-probe")
    assert response.status_code == 500
    assert marker not in response.text
    assert marker not in caplog.text


def test_compose_requires_secrets_and_forwards_bootstrap():
    compose = (ROOT / "docker-compose.yml").read_text()
    for name in ("SECRET_KEY", "IP_HASH_SECRET", "POSTGRES_PASSWORD"):
        assert "${" + name + ":?" in compose
        assert "${" + name + ":-" not in compose
    for name in ("BOOTSTRAP_ADMIN", "DEFAULT_ADMIN_PASSWORD", "DEFAULT_ADMIN_USERNAME", "DEFAULT_ADMIN_EMAIL"):
        assert name + "=${" + name in compose
    assert "BOOTSTRAP_ADMIN=${BOOTSTRAP_ADMIN:-false}" in compose
    assert "DEFAULT_ADMIN_PASSWORD=${DEFAULT_ADMIN_PASSWORD:-}" in compose
    db_section = compose.split("  backend:", 1)[0]
    assert "    ports:" not in db_section
    assert "127.0.0.1:" in (ROOT / "compose.development.yml").read_text()


def test_lifespan_does_not_swallow_bootstrap_failure():
    import ast

    tree = ast.parse((ROOT / "backend/app/main.py").read_text(encoding="utf-8"))
    lifespan = next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "lifespan")
    # Structural check only: never enter the production lifespan or initialize ML.
    assert any(
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Await)
        and isinstance(node.value.value, ast.Call)
        and isinstance(node.value.value.func, ast.Name)
        and node.value.value.func.id == "init_db"
        for node in ast.walk(lifespan)
    )
    # Cleanup may wrap startup in try/finally, but must never catch bootstrap
    # failure or suppress it by returning from a finally block.
    for node in ast.walk(lifespan):
        if isinstance(node, ast.Try) and any(
            isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "init_db"
            for statement in node.body
            for child in ast.walk(statement)
        ):
            assert not node.handlers
            assert not any(
                isinstance(child, ast.Return) for statement in node.finalbody for child in ast.walk(statement)
            )


@pytest.mark.parametrize(
    "overrides",
    [
        {"DEBUG": True},
        {"CORS_ORIGINS": ["*"]},
        {"CORS_ORIGINS": ["null"]},
        {"ALGORITHM": "none"},
        {"ALGORITHM": "RS256"},
    ],
)
def test_phase16_production_configuration_rejected(settings_factory, production_values, overrides):
    from backend.app.core.secret_policy import ConfigurationError

    with pytest.raises(ConfigurationError):
        settings_factory(**production_values, **overrides)


def test_phase16_production_defaults_disable_debug(settings_factory, production_values):
    assert settings_factory(**production_values).DEBUG is False


@pytest.mark.parametrize("failure", [None, "audit-flush", "commit"])
def test_bootstrap_user_and_audit_share_one_commit(
    failure,
    bootstrap_module,
    db_session,
    settings_factory,
    production_values,
    monkeypatch,
):
    from backend.app.repositories import user_repo

    monkeypatch.setattr(
        bootstrap_module,
        "settings",
        settings_factory(**production_values, BOOTSTRAP_ADMIN=True, DEFAULT_ADMIN_PASSWORD=secrets.token_urlsafe(24)),
    )
    monkeypatch.setattr(user_repo, "get_password_hash", lambda password: "unused-synthetic-hash")
    db_session.execute.side_effect = None
    db_session.execute.return_value = SimpleNamespace(scalar_one=lambda: 0)
    staged, durable = [], []
    db_session.add.side_effect = staged.append

    async def flush():
        if failure == "audit-flush" and len(staged) == 2:
            raise RuntimeError("synthetic audit failure")

    async def commit():
        if failure == "commit":
            raise RuntimeError("synthetic commit failure")
        durable.extend(staged)
        staged.clear()

    async def rollback():
        staged.clear()

    db_session.flush.side_effect = flush
    db_session.commit.side_effect = commit
    db_session.rollback.side_effect = rollback
    if failure:
        with pytest.raises(bootstrap_module.BootstrapError):
            asyncio.run(bootstrap_module.init_db(db_session))
        assert durable == staged == []
        db_session.rollback.assert_awaited_once()
        if failure == "audit-flush":
            db_session.commit.assert_not_awaited()
    else:
        asyncio.run(bootstrap_module.init_db(db_session))
        assert [type(item).__name__ for item in durable] == ["AdminUser", "AuditLog"]
        assert durable[1].actor_id == durable[0].id
        assert durable[1].action == "USER_BOOTSTRAP"
        db_session.commit.assert_awaited_once()
        db_session.rollback.assert_not_awaited()
    db_session.refresh.assert_not_awaited()
