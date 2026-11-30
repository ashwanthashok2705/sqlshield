"""Task 7 failure-path diagnostics, using synthetic data and guarded I/O only."""

import asyncio
import hashlib
import io
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest

MARKERS = [
    "SQL_SYNTHETIC_PRIVATE",
    "PASSWORD_SYNTHETIC_PRIVATE",
    "TOKEN_SYNTHETIC_PRIVATE",
    "SERVICE_SYNTHETIC_PRIVATE",
]


@pytest.fixture(params=[False, True], ids=["debug-off", "debug-on"])
def debug_mode(request, security_modules, monkeypatch, caplog):
    monkeypatch.setattr(security_modules.main.settings, "DEBUG", request.param)
    caplog.set_level(logging.DEBUG if request.param else logging.INFO)


def assert_safe_events(caplog, operation, extra_markers=()):
    records = [r for r in caplog.records if r.name.startswith(("sqlshield.", "uvicorn.error"))]
    assert records
    events = []
    for record in records:
        assert record.exc_info is None
        assert record.exc_text is None
        assert record.stack_info is None
        rendered = logging.Formatter("%(message)s").format(record)
        assert len(rendered) < 1500
        for marker in [*MARKERS, *extra_markers]:
            assert marker not in rendered
            assert marker not in repr(record.args)
        if isinstance(record.args, dict) and record.args.get("operation") == operation:
            event = record.args
            assert UUID(event["event_id"]).version == 4
            assert event["event"] == "operation_failed"
            assert event["error_category"]
            assert set(event) <= {
                "event",
                "event_id",
                "operation",
                "error_category",
                "method",
                "route",
                "request_id_hash",
                "correlation_hash",
            }
            events.append(event)
    assert events
    return events[-1]


@pytest.mark.parametrize(
    "correlation",
    [
        "legitimate-body-id",
        MARKERS[0],
        MARKERS[0] + "\nFORGED",
        MARKERS[1] + "\r\nFORGED",
        MARKERS[2] + "\x00\x1b\t",
        MARKERS[3] * 1000,
    ],
)
def test_persistence_failure_logs_are_safe(
    correlation,
    debug_mode,
    detection_route,
    detection_results,
    client_factory,
    security_modules,
    authenticate,
    service_stub,
    repositories,
    caplog,
):
    path, payload, method = detection_route
    field = "request_id" if method == "detect" else "batch_id"
    payload[field] = correlation
    repo = repositories.history.persist_detection if method == "detect" else repositories.history.persist_batch
    repo.side_effect = RuntimeError("\n".join(MARKERS))
    # The stub echoes IDs just as the real service does: responses retain compatibility.
    if method == "detect":
        detection_results[method].request_id = correlation
    else:
        detection_results[method].batch_id = correlation
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.post(path, json=payload, headers=authenticate("analyst"))
    assert response.status_code == 200
    assert response.json() == detection_results[method].model_dump(mode="json")
    assert response.json()[field] == correlation
    repo.assert_awaited_once()
    getattr(service_stub, method).assert_called_once()
    event = assert_safe_events(caplog, "persist_single" if method == "detect" else "persist_batch", (correlation,))
    assert event["route"] == path
    assert len(event["correlation_hash"]) == 64
    if correlation == "legitimate-body-id":
        assert event["correlation_hash"] == hashlib.sha256(correlation.encode()).hexdigest()


def test_detection_inference_failure(
    debug_mode,
    detection_route,
    client_factory,
    security_modules,
    authenticate,
    service_stub,
    repositories,
    caplog,
):
    path, payload, method = detection_route
    getattr(service_stub, method).side_effect = RuntimeError(" ".join(MARKERS))
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.post(path, json=payload, headers=authenticate())
    assert response.status_code == 500
    for marker in MARKERS:
        assert marker not in response.text
    repositories.history.persist_detection.assert_not_awaited()
    repositories.history.persist_batch.assert_not_awaited()
    assert_safe_events(caplog, "detect_single" if method == "detect" else "detect_batch")


def test_explanation_failure(debug_mode, client_factory, security_modules, authenticate, service_stub, caplog):
    service_stub.explain.side_effect = RuntimeError(" ".join(MARKERS))
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.post("/api/v1/explain", json={"query": "SELECT 1"}, headers=authenticate())
    assert response.status_code == 500
    assert response.json()["detail"] == "An error occurred while computing SHAP feature attributions."
    assert_safe_events(caplog, "explain")


def test_database_connectivity_failure(debug_mode, security_modules, monkeypatch, caplog):
    context = Mock()
    context.__aenter__ = AsyncMock(side_effect=RuntimeError(" ".join(MARKERS)))
    context.__aexit__ = AsyncMock(return_value=False)
    # Replace the connection boundary itself; never call a driver or real engine connection.
    connect = Mock(return_value=context)
    monkeypatch.setattr(security_modules.db, "async_engine", SimpleNamespace(connect=connect))
    assert asyncio.run(security_modules.db.check_database_connectivity()) is False
    connect.assert_called_once()
    assert_safe_events(caplog, "database_connectivity")


def test_metadata_failure(debug_mode, security_modules, monkeypatch, caplog):
    module = security_modules.service
    monkeypatch.setattr(module.os.path, "exists", lambda path: True)
    monkeypatch.setattr(module, "open", Mock(return_value=io.StringIO("{}")), raising=False)
    monkeypatch.setattr(module.json, "load", Mock(side_effect=RuntimeError(" ".join(MARKERS))))
    result = module.DetectionService().get_models()
    assert result.components
    assert_safe_events(caplog, "read_metadata")


def test_uvicorn_real_exception_boundary(debug_mode, security_modules, monkeypatch, caplog):
    from uvicorn.protocols.http.h11_impl import RequestResponseCycle

    # Exercise the installed Uvicorn catch/log path without starting a server/socket.
    cycle = object.__new__(RequestResponseCycle)
    cycle.scope = {}
    cycle.receive = AsyncMock()
    cycle.send = AsyncMock()
    cycle.logger = logging.getLogger("uvicorn.error")
    cycle.response_started = False
    cycle.send_500_response = AsyncMock()
    monkeypatch.setattr(cycle.logger, "propagate", True)

    async def broken_app(scope, receive, send):
        raise RuntimeError(" ".join(MARKERS))

    asyncio.run(cycle.run_asgi(broken_app))
    cycle.send_500_response.assert_awaited_once()
    assert_safe_events(caplog, "server_failure")


def test_unhandled_application_exception_still_propagates(debug_mode, app_factory, caplog):
    from fastapi.testclient import TestClient

    app = app_factory()

    @app.get("/failure-probe")
    async def failure():
        raise RuntimeError(" ".join(MARKERS))

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/failure-probe")
        assert response.status_code == 500
        assert all(marker not in response.text for marker in MARKERS)
    with TestClient(app) as client, pytest.raises(RuntimeError):
        client.get("/failure-probe")
    assert all(marker not in caplog.text for marker in MARKERS)


def test_hostile_metadata_and_cached_server_traceback(debug_mode, caplog):
    from backend.app.core.request_logging import SafeServerErrorFilter, failure_diagnostics

    class Hostile:
        def __repr__(self):
            raise AssertionError("Must not format arbitrary metadata")

        __str__ = __repr__

    event = failure_diagnostics("not-an-approved-operation", correlation=Hostile())
    assert event["operation"] == "unknown_operation"
    assert len(event["correlation_hash"]) == 64
    record = logging.LogRecord("uvicorn.error", logging.CRITICAL, "", 0, Hostile(), (Hostile(),), None)
    record.exc_text = " ".join(MARKERS)
    record.stack_info = " ".join(MARKERS)
    record.message = " ".join(MARKERS)
    assert SafeServerErrorFilter().filter(record)
    assert all(marker not in logging.Formatter().format(record) for marker in MARKERS)
    assert record.exc_info is record.exc_text is record.stack_info is None


def test_scoring_metadata_matches_engine_contract(security_modules, monkeypatch):
    monkeypatch.setattr(security_modules.service.os.path, "exists", lambda path: False)
    result = security_modules.service.DetectionService().get_models()
    metrics = result.components["hybrid_engine"].metrics
    assert result.components["hybrid_engine"].status == "unavailable"
    assert metrics["fusion_method"] == "maximum_signal_plus_bonuses"
    assert metrics["synergy_factor"] == metrics["category_weight"] == 0.15
    assert metrics["decision_thresholds"] == {"monitor": 20.0, "review": 40.0, "block": 70.0}
    assert metrics["risk_category_boundaries"] == [20.0, 50.0, 75.0]
    assert "ml_weight" not in metrics and "rule_weight" not in metrics


@pytest.mark.parametrize("ready", [False, True])
def test_public_readiness_retains_semantics_without_private_errors(
    ready,
    security_modules,
    service_stub,
    client_factory,
    monkeypatch,
):
    import importlib
    from datetime import UTC, datetime

    from backend.app.schemas.health import ComponentReadinessStatus, ReadinessResponse

    health = importlib.import_module("backend.app.api.v1.health")
    original = ReadinessResponse(
        status="degraded" if ready else "not_ready",
        ready=ready,
        timestamp=datetime.now(UTC),
        components={
            "supervised_ml": ComponentReadinessStatus(
                status="available" if ready else "unavailable", required=True, details=" ".join(MARKERS)
            ),
            "isolation_forest": ComponentReadinessStatus(status="degraded", required=False, details=" ".join(MARKERS)),
        },
    )
    # Even successful component details should be server-owned, but test raw failure fields only.
    if ready:
        original.components["supervised_ml"].details = "Operational"
    service_stub.get_readiness.return_value = original
    monkeypatch.setattr(health, "check_database_connectivity", AsyncMock(return_value=False))
    with client_factory(security_modules.main.api_v1_router) as client:
        response = client.get("/api/v1/ready")
    assert response.status_code == (200 if ready else 503)
    assert response.json()["ready"] is ready
    assert response.json()["status"] == original.status
    assert response.json()["components"]["supervised_ml"]["required"] is True
    assert all(marker not in response.text for marker in MARKERS)
    assert MARKERS[0] in original.components["isolation_forest"].details
