"""Harness checks only; these do not implement or require R1-R4 remediations."""

import importlib
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


def test_connection_and_artifact_guards(isolation_guard, security_modules):
    """Exercise interception points, never a real connection/artifact read."""
    import asyncpg
    import joblib
    import psycopg2

    error = isolation_guard.error_type
    artifact = Path(__file__).with_name("never-created.joblib")
    assert not issubclass(error, Exception)
    for attempt in (
        lambda: security_modules.db.engine.connect(),
        lambda: security_modules.db.engine.raw_connection(),
        lambda: security_modules.db.engine.pool.connect(),
        lambda: psycopg2.connect(),
        lambda: asyncpg.connect(),
        lambda: asyncpg.create_pool(),
        lambda: socket.create_connection(("database.invalid", 5432)),
        lambda: joblib.load(artifact),
        lambda: artifact.with_suffix(".npy").read_bytes(),
        lambda: importlib.import_module("ml.src.hybrid.hybrid_engine"),
        lambda: importlib.import_module("alembic.command"),
    ):
        with pytest.raises(error):
            attempt()
    with socket.socket() as sock:
        with pytest.raises(error):
            sock.connect(("database.invalid", 5432))


def test_lightweight_startup_and_service_override(client_factory, security_modules, service_stub, authenticate):
    from backend.app.schemas.explain import ExplainResponse

    service_stub.explain.side_effect = None
    service_stub.explain.return_value = ExplainResponse(
        query="SELECT 1",
        predicted_class=0,
        malicious_probability=0.1,
        decision_margin=0.0,
        base_value=0.0,
        additivity_delta=0.0,
        top_positive_features=[],
        top_negative_features=[],
        human_readable_explanation="Synthetic harness response",
        status="available",
        inference_time_ms=0.0,
    )
    with client_factory(security_modules.explain.router) as client:
        response = client.post("/api/v1/explain", json={"query": "SELECT 1"}, headers=authenticate("analyst"))
    assert response.status_code == 200
    assert response.json()["human_readable_explanation"] == "Synthetic harness response"
    service_stub.explain.assert_called_once_with(query="SELECT 1", top_k=10)
    assert security_modules.service.DetectionService._instance is None
    assert "backend.app.db.init_db" not in sys.modules
    assert not any(name == "ml" or name.startswith("ml.") for name in sys.modules)


def test_production_startup_and_real_ml_are_blocked(isolation_guard, security_modules):
    error = isolation_guard.error_type
    with pytest.raises(error):
        security_modules.main.app.router.lifespan_context(security_modules.main.app)
    with pytest.raises(error):
        security_modules.service.DetectionService().initialize()


@pytest.mark.parametrize("role,expected", [("analyst", 200), ("viewer", 403)])
def test_real_authentication_and_permission_dependencies(
    role,
    expected,
    app_factory,
    security_modules,
    authenticate,
):
    from fastapi import Depends
    from fastapi.testclient import TestClient

    from backend.app.core.rbac import Permission

    app = app_factory()
    dependency = security_modules.auth.require_permission(Permission.DETECTION_SUBMIT)

    @app.get("/permission-probe")
    async def probe(user=Depends(dependency)):
        return {"role": user.role}

    headers = authenticate(role)
    with TestClient(app) as client:
        assert client.get("/permission-probe").status_code == 401
        assert client.get("/permission-probe", headers=headers).status_code == expected


def test_real_auth_route_with_repository_stubs(client_factory, security_modules, repositories):
    repositories.user.get_by_identifier.side_effect = None
    repositories.user.get_by_identifier.return_value = None
    repositories.audit.record_event.side_effect = None
    repositories.audit.record_event.return_value = None
    # Synthetic input only. No real account, hashing, or database is involved.
    with client_factory(security_modules.auth_routes.router) as client:
        response = client.post("/api/v1/auth/login", json={"username": "missing-user", "password": "fixture-only"})
    assert response.status_code == 401
    repositories.user.get_by_identifier.assert_awaited_once()
    repositories.audit.record_event.assert_awaited_once()


def test_validation_handler_and_log_capture(client_factory, security_modules, service_stub, caplog, authenticate):
    # Test neutral validation metadata only: redaction remediation is out of scope.
    with caplog.at_level("WARNING", logger="sqlshield.main"):
        with client_factory(security_modules.explain.router) as client:
            response = client.post(
                "/api/v1/explain", json={"query": "SELECT 1", "top_k": 0}, headers=authenticate("analyst")
            )
    assert response.status_code == 422
    assert response.json()["detail"][0]["field"] == "body -> top_k"
    assert response.json()["request_id"] == response.headers["X-Request-ID"]
    assert any(record.name == "sqlshield.main" for record in caplog.records)
    service_stub.explain.assert_not_called()


def test_detection_route_with_mock_transaction(
    client_factory, security_modules, service_stub, repositories, db_session, anonymous_detection
):
    from datetime import UTC, datetime

    from backend.app.schemas.detection import DetectionResponse

    result = DetectionResponse(
        request_id="isolated-detection",
        timestamp=datetime.now(UTC),
        status="success",
        input_length=8,
        hybrid_risk_score=0.0,
        risk_level="LOW",
        decision="ALLOW",
        decision_explanation="Synthetic harness response",
        is_blocked=False,
        total_latency_ms=0.0,
        degraded_mode=False,
        evidence={},
        ml_result={
            "model_id": "stub",
            "model_version": "stub",
            "predicted_class": 0,
            "malicious_probability": 0.0,
            "confidence": 1.0,
            "inference_time_ms": 0.0,
            "status": "available",
        },
        rule_result={
            "is_malicious": False,
            "match_count": 0,
            "highest_severity": "NONE",
            "evaluation_time_ms": 0.0,
            "status": "available",
        },
    )
    service_stub.detect.side_effect = None
    service_stub.detect.return_value = result
    repositories.history.persist_detection.side_effect = None
    repositories.history.persist_detection.return_value = SimpleNamespace(id="stub-record")
    with client_factory(security_modules.detect.router) as client:
        response = client.post("/api/v1/detect", json={"query": "SELECT 1"})
    assert response.status_code == 200
    service_stub.detect.assert_called_once()
    repositories.history.persist_detection.assert_awaited_once()
    db_session.__aenter__.assert_awaited_once()
    db_session.execute.assert_not_awaited()
    db_session.commit.assert_not_awaited()


def test_unconfigured_mock_database_fails_closed(db_session, isolation_guard):
    import asyncio

    with pytest.raises(isolation_guard.error_type):
        asyncio.run(db_session.execute("never executed"))
