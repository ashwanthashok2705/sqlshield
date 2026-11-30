"""Opt-in, process-isolated security harness; never use integration conftest.py."""

import ast
import builtins
import importlib
import importlib.abc
import io
import logging
import os
import secrets
import socket
import subprocess
import sys
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, create_autospec
from uuid import uuid4

import pytest

SUITE = Path(__file__).resolve().parent
ROOT = SUITE.parent.parent


class IsolationViolation(BaseException):
    """Bypass production 'except Exception' fallbacks so isolation fails closed."""


class IsolationGuard(importlib.abc.MetaPathFinder):
    """Block external I/O before application imports and test collection."""

    error_type = IsolationViolation

    def __init__(self):
        self.patch = pytest.MonkeyPatch()
        self.blocked = Counter()

    def deny(self, boundary):
        def blocked(*args, **kwargs):
            self.blocked[boundary] += 1
            # Never include call arguments: they may contain credentials or payloads.
            raise IsolationViolation(f"Isolated security suite blocked: {boundary}")

        return blocked

    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"ml", "shap", "sklearn", "xgboost", "alembic"}:
            self.deny("ML or migration import")()
        return None

    def install(self):
        # Remove Settings inputs inherited from the shell, without displaying them.
        tree = ast.parse((ROOT / "backend/app/core/config.py").read_text(encoding="utf-8"))
        settings_class = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Settings")
        for node in settings_class.body:
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                self.patch.delenv(node.target.id, raising=False)
        self.patch.setenv("ENVIRONMENT", "testing")
        self.patch.setenv("DEBUG", "False")
        for name in ("SECRET_KEY", "IP_HASH_SECRET", "DEFAULT_ADMIN_PASSWORD", "POSTGRES_PASSWORD"):
            self.patch.setenv(name, secrets.token_urlsafe(48))
        self.patch.setenv("DATABASE_URL", "postgresql://isolated@database.invalid/isolated")
        self.patch.setenv("ASYNC_DATABASE_URL", "postgresql+asyncpg://isolated@database.invalid/isolated")

        from pydantic_settings.sources import DotEnvSettingsSource

        # Do not read the developer's .env, even if one is added later.
        self.patch.setattr(DotEnvSettingsSource, "_read_env_files", lambda source: {})

        import asyncpg
        import psycopg2
        from sqlalchemy.engine import Engine
        from sqlalchemy.pool import Pool

        for target, name in (
            (Engine, "connect"),
            (Engine, "raw_connection"),
            (Pool, "connect"),
            (psycopg2, "connect"),
            (asyncpg, "connect"),
            (asyncpg, "create_pool"),
        ):
            self.patch.setattr(target, name, self.deny(f"database {name}"))

        # Windows event loops may implement socketpair using private loopback TCP.
        # Permit only the synchronous stdlib socketpair construction, never app I/O.
        internal_pair = ContextVar("security_socketpair", default=False)
        original_pair = socket.socketpair

        def socketpair(*args, **kwargs):
            token = internal_pair.set(True)
            try:
                return original_pair(*args, **kwargs)
            finally:
                internal_pair.reset(token)

        for name in ("connect", "connect_ex"):
            original = getattr(socket.socket, name)

            def connect(sock, address, _original=original):
                if internal_pair.get():
                    return _original(sock, address)
                self.deny("network connection")()

            self.patch.setattr(socket.socket, name, connect)
        self.patch.setattr(socket, "socketpair", socketpair)
        self.patch.setattr(socket, "create_connection", self.deny("network connection"))
        self.patch.setattr(subprocess, "Popen", self.deny("subprocess or migration"))
        self.patch.setattr(os, "system", self.deny("subprocess or migration"))

        import joblib

        self.patch.setattr(joblib, "load", self.deny("artifact loading"))
        for target in (builtins, io):
            original_open = target.open

            def guarded_open(file, *args, _original=original_open, **kwargs):
                if isinstance(file, (str, os.PathLike)):
                    if Path(file).suffix.lower() in {".joblib", ".pkl", ".pickle", ".npz", ".npy"}:
                        self.deny("artifact file access")()
                return _original(file, *args, **kwargs)

            self.patch.setattr(target, "open", guarded_open)
        sys.meta_path.insert(0, self)

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
        self.patch.undo()


def pytest_configure(config):
    # Refuse mixed collection before importing any production modules.
    if config.inipath != SUITE / "pytest.ini":
        raise pytest.UsageError("Run this suite separately with -c backend/security_tests/pytest.ini")
    for arg in config.args:
        path = Path(arg.split("::", 1)[0]).resolve()
        if not path.is_relative_to(SUITE):
            raise pytest.UsageError("Isolated security tests cannot collect outside backend/security_tests")
    if any(name == "backend.app" or name.startswith("backend.app.") for name in sys.modules):
        raise pytest.UsageError("Use a fresh pytest process; application modules were already imported")
    guard = IsolationGuard()
    config._sqlshield_guard = guard
    try:
        guard.install()
    except BaseException:
        guard.close()
        raise


def pytest_unconfigure(config):
    guard = getattr(config, "_sqlshield_guard", None)
    if guard is not None:
        guard.close()


@pytest.fixture(scope="session")
def isolation_guard(pytestconfig):
    return pytestconfig._sqlshield_guard


@pytest.fixture(scope="session")
def security_modules(isolation_guard):
    service = importlib.import_module("backend.app.services.detection_service")
    isolation_guard.patch.setattr(service.DetectionService, "initialize", isolation_guard.deny("ML initialization"))
    isolation_guard.patch.setattr(
        service.DetectionService, "get_instance", isolation_guard.deny("real service singleton")
    )
    # Importing main defines handlers/routes but must not configure the process logger.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(logging, "basicConfig", lambda **kwargs: None)
        main = importlib.import_module("backend.app.main")
    isolation_guard.patch.setattr(main.app.router, "lifespan_context", isolation_guard.deny("production lifespan"))
    isolation_guard.patch.setattr(main, "lifespan", isolation_guard.deny("production lifespan"))
    return SimpleNamespace(
        main=main,
        service=service,
        auth=importlib.import_module("backend.app.dependencies.auth"),
        db=importlib.import_module("backend.app.db.session"),
        detect=importlib.import_module("backend.app.api.v1.detect"),
        explain=importlib.import_module("backend.app.api.v1.explain"),
        auth_routes=importlib.import_module("backend.app.api.v1.auth"),
    )


@pytest.fixture
def anonymous_detection(security_modules, monkeypatch):
    """Explicit local-demo compatibility opt-in; secure defaults stay unchanged."""
    monkeypatch.setattr(security_modules.auth.settings, "ALLOW_ANONYMOUS_DETECTION", True)


@pytest.fixture
def db_session(security_modules, isolation_guard):
    from sqlalchemy.ext.asyncio import AsyncSession

    session = create_autospec(AsyncSession, instance=True, spec_set=True)
    for name in ("execute", "scalar", "scalars", "commit", "flush", "refresh", "run_sync", "connection"):
        getattr(session, name).side_effect = isolation_guard.deny(f"unconfigured mock session {name}")
    session.__aenter__.return_value = session
    session.__aexit__.return_value = False
    return session


@pytest.fixture
def repositories(security_modules, monkeypatch, isolation_guard):
    import inspect

    from backend.app.repositories.audit_repo import AuditRepository
    from backend.app.repositories.history_repo import HistoryRepository
    from backend.app.repositories.user_repo import UserRepository

    stubs = {}
    for label, repository in (("audit", AuditRepository), ("history", HistoryRepository), ("user", UserRepository)):
        methods = {}
        for name in vars(repository):
            method = getattr(repository, name)
            if not name.startswith("_") and inspect.iscoroutinefunction(method):
                stub = AsyncMock(
                    spec=method, side_effect=isolation_guard.deny(f"unconfigured repository {label}.{name}")
                )
                monkeypatch.setattr(repository, name, stub)
                methods[name] = stub
        stubs[label] = SimpleNamespace(**methods)
    return SimpleNamespace(**stubs)


@pytest.fixture
def service_stub(security_modules, isolation_guard):
    stub = create_autospec(security_modules.service.DetectionService(), instance=True, spec_set=True)
    stub.is_ready = True
    stub.shap_explainer = SimpleNamespace(is_available=True)
    for name in ("detect", "detect_batch", "explain", "initialize", "get_rules", "get_models"):
        getattr(stub, name).side_effect = isolation_guard.deny(f"unconfigured service {name}")
    return stub


@pytest.fixture
def user_factory(security_modules):
    from backend.app.models.user import AdminUser

    def make_user(role="analyst", active=True):
        return AdminUser(
            id=uuid4(),
            username="isolated-user",
            email="isolated@example.test",
            password_hash="unused-test-hash",
            role=role,
            is_active=active,
        )

    return make_user


@pytest.fixture
def authenticate(db_session, user_factory):
    """Keep real JWT decoding/user authorization; stub only the database lookup."""
    from backend.app.core.security import create_access_token

    def as_user(role="analyst", active=True):
        user = user_factory(role, active)
        result = SimpleNamespace(scalar_one_or_none=lambda: user)
        db_session.execute.side_effect = None
        db_session.execute.return_value = result
        return {"Authorization": f"Bearer {create_access_token(user.id, user.role)}"}

    return as_user


@pytest.fixture
def app_factory(security_modules, db_session, repositories, service_stub, monkeypatch):
    """Fresh app, real handlers/auth, explicit database and service seams."""
    from fastapi import FastAPI
    from fastapi.exceptions import RequestValidationError

    from backend.app.core.middleware import RequestIDAndTimingMiddleware

    def make_app(*routers):
        app = FastAPI()  # No production lifespan or startup callbacks.
        app.add_middleware(RequestIDAndTimingMiddleware)
        app.add_exception_handler(RequestValidationError, security_modules.main.validation_exception_handler)
        app.add_exception_handler(Exception, security_modules.main.generic_exception_handler)

        async def fake_db():
            yield db_session

        app.dependency_overrides[security_modules.db.get_async_db] = fake_db
        app.dependency_overrides[security_modules.service.get_detection_service] = lambda: service_stub
        # detect.py opens a session directly rather than through Depends.
        monkeypatch.setattr(security_modules.detect, "AsyncSessionLocal", lambda: db_session)
        for router in routers:
            app.include_router(router, prefix="/api/v1")
        return app

    return make_app


@pytest.fixture
def client_factory(app_factory):
    from fastapi.testclient import TestClient

    @contextmanager
    def make_client(*routers):
        with TestClient(app_factory(*routers)) as client:
            yield client

    return make_client


@pytest.fixture(params=["single", "batch"])
def detection_route(request):
    if request.param == "single":
        return "/api/v1/detect", {"query": "SELECT 1"}, "detect"
    return "/api/v1/detect/batch", {"queries": ["SELECT 1"]}, "detect_batch"


@pytest.fixture
def detection_results(security_modules, service_stub, repositories):
    from backend.app.schemas.detection import BatchDetectionResponse, BatchItemResult, DetectionResponse

    single = DetectionResponse(
        request_id="isolated-r3",
        timestamp=datetime.now(UTC),
        status="success",
        input_length=8,
        hybrid_risk_score=0,
        risk_level="LOW",
        decision="ALLOW",
        decision_explanation="Synthetic detection",
        is_blocked=False,
        total_latency_ms=0,
        degraded_mode=False,
        evidence={},
        ml_result={
            "model_id": "stub",
            "model_version": "stub",
            "predicted_class": 0,
            "malicious_probability": 0,
            "confidence": 1,
            "inference_time_ms": 0,
            "status": "available",
        },
        rule_result={
            "is_malicious": False,
            "match_count": 0,
            "highest_severity": "NONE",
            "evaluation_time_ms": 0,
            "status": "available",
        },
    )
    batch = BatchDetectionResponse(
        batch_id="isolated-r3-batch",
        total_queries=1,
        processed_count=1,
        successful_count=1,
        failed_count=0,
        total_latency_ms=0,
        results=[BatchItemResult(index=0, status="success", detection=single)],
    )
    for name, result in (("detect", single), ("detect_batch", batch)):
        getattr(service_stub, name).side_effect = None
        getattr(service_stub, name).return_value = result
    for name in ("persist_detection", "persist_batch"):
        getattr(repositories.history, name).side_effect = None
        getattr(repositories.history, name).return_value = None
    return {"detect": single, "detect_batch": batch}
