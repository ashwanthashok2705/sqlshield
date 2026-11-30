"""Phase 14 real auth/RBAC with stub sessions, no DB, lifespan or artifacts."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from sqlshield_gateway.alerts import AlertEngine
from sqlshield_gateway.telemetry import Collector, SecurityEvent


@pytest.fixture
def monitoring(security_modules, monkeypatch):
    from backend.app.api.v1 import monitoring as route
    from backend.app.core import observability as obs

    monkeypatch.setattr(obs, "collector", Collector())
    monkeypatch.setattr(obs, "alerts", AlertEngine())
    return route


@pytest.mark.parametrize(
    "role,expected", [("admin", 200), ("analyst", 200), ("developer", 403), ("ml_engineer", 403), ("viewer", 403)]
)
def test_monitoring_role_matrix(monitoring, client_factory, authenticate, service_stub, role, expected):
    service_stub.get_readiness.return_value = SimpleNamespace(ready=False, components={})
    with client_factory(monitoring.router) as client:
        response = client.get("/api/v1/monitoring/summary", headers=authenticate(role))
    assert response.status_code == expected
    if expected == 200:
        data = response.json()
        assert data["health"]["detector_ready"] is False
        assert data["health"]["database"] == "unknown"
        assert data["gateway"]["protected_requests"] == 0
        assert response.headers["cache-control"] == "no-store"
    else:
        service_stub.get_readiness.assert_not_called()


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer synthetic.invalid"},
        {"Authorization": "Basic synthetic"},
        {"X-SQLShield-Service-Key": "SYNTHETIC_key_only_123456789012345678901234567890"},
    ],
)
def test_monitoring_auth_required(monitoring, client_factory, headers):
    with client_factory(monitoring.router) as client:
        assert client.get("/api/v1/monitoring/summary", headers=headers).status_code == 401


@pytest.mark.parametrize(
    "query", ["window_seconds=0", "window_seconds=3601", "limit=101", "offset=-1", "window_seconds=SYNTHETIC_PRIVATE"]
)
def test_monitoring_query_bounds(monitoring, client_factory, authenticate, query):
    with client_factory(monitoring.router) as client:
        response = client.get("/api/v1/monitoring/summary?" + query, headers=authenticate("admin"))
    assert response.status_code == 422
    assert "SYNTHETIC_PRIVATE" not in response.text


def test_no_sensitive_health_details_and_partial_alerts(
    monitoring, client_factory, authenticate, service_stub, monkeypatch
):
    service_stub.get_readiness.return_value = SimpleNamespace(
        ready=True,
        components={
            "supervised_ml": SimpleNamespace(status="unavailable", details="SYNTHETIC_PRIVATE"),
            "SYNTHETIC_PRIVATE": SimpleNamespace(status="available"),
        },
    )
    monkeypatch.setattr(
        monitoring.obs.alerts, "evaluate", lambda _: (_ for _ in ()).throw(RuntimeError("SYNTHETIC_PRIVATE"))
    )
    with client_factory(monitoring.router) as client:
        response = client.get("/api/v1/monitoring/summary", headers=authenticate("analyst"))
    assert response.status_code == 200
    assert response.json()["status"] == "partial"
    assert "SYNTHETIC_PRIVATE" not in response.text


def test_metric_unavailable(monitoring, client_factory, authenticate, monkeypatch):
    monkeypatch.setattr(
        monitoring.obs.collector, "snapshot", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("SYNTHETIC_PRIVATE"))
    )
    with client_factory(monitoring.router) as client:
        response = client.get("/api/v1/monitoring/summary", headers=authenticate("admin"))
    assert response.status_code == 503 and "SYNTHETIC_PRIVATE" not in response.text


def gateway_event(**kwargs):
    return SecurityEvent(
        source="gateway", kind="gateway_decision", decision="BLOCK", outcome="DENY", execution="NOT_STARTED", **kwargs
    )


@pytest.mark.parametrize(
    "role,expected", [("admin", 200), ("analyst", 403), ("ml_engineer", 403), ("developer", 403), ("viewer", 403)]
)
def test_ingest_roles_and_durable_ack(monitoring, client_factory, authenticate, monkeypatch, role, expected):
    event = gateway_event()
    persist = AsyncMock(return_value={event.event_id})
    monkeypatch.setattr(monitoring, "persist_gateway_events", persist)
    with client_factory(monitoring.router) as client:
        response = client.post(
            "/api/v1/monitoring/gateway-events",
            headers=authenticate(role),
            json={"events": [event.model_dump(mode="json")]},
        )
    assert response.status_code == expected
    if expected == 200:
        assert response.json()["acknowledged"] is True
        assert monitoring.obs.collector.snapshot()["gateway"]["denied"] == 1
        persist.assert_awaited_once()
    else:
        persist.assert_not_called()


def test_audit_failure_not_acknowledged(monitoring, client_factory, authenticate, monkeypatch, db_session, caplog):
    monkeypatch.setattr(monitoring, "persist_gateway_events", AsyncMock(side_effect=RuntimeError("SYNTHETIC_PRIVATE")))
    with client_factory(monitoring.router) as client:
        response = client.post(
            "/api/v1/monitoring/gateway-events",
            headers=authenticate("admin"),
            json={"events": [gateway_event().model_dump(mode="json")]},
        )
    assert response.status_code == 503
    assert "SYNTHETIC_PRIVATE" not in response.text + caplog.text
    assert monitoring.obs.collector.snapshot()["security"]["audit_failures"] == 1
    assert monitoring.obs.collector.snapshot()["gateway"]["protected_requests"] == 0
    db_session.rollback.assert_awaited_once()


@pytest.mark.parametrize("case", ["empty", "oversized", "wrong_source", "raw_sql", "stale", "future", "invalid_kind"])
def test_ingestion_validation(monitoring, client_factory, authenticate, monkeypatch, case):
    event = gateway_event().model_dump(mode="json")
    events = [event]
    if case == "empty":
        events = []
    if case == "oversized":
        events = [event] * 51
    if case == "wrong_source":
        event["source"] = "backend"
    if case == "raw_sql":
        event["query"] = "SYNTHETIC_PRIVATE"
    if case == "stale":
        event["timestamp"] = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    if case == "future":
        event["timestamp"] = (datetime.now(UTC) + timedelta(hours=2)).isoformat()
    if case == "invalid_kind":
        event["kind"] = "SYNTHETIC_PRIVATE"
    persist = AsyncMock()
    monkeypatch.setattr(monitoring, "persist_gateway_events", persist)
    with client_factory(monitoring.router) as client:
        response = client.post(
            "/api/v1/monitoring/gateway-events", headers=authenticate("admin"), json={"events": events}
        )
    assert response.status_code == 422
    assert "SYNTHETIC_PRIVATE" not in response.text
    persist.assert_not_called()


def test_duplicate_persistence_not_counted(monitoring, client_factory, authenticate, monkeypatch):
    monkeypatch.setattr(monitoring, "persist_gateway_events", AsyncMock(return_value=set()))
    with client_factory(monitoring.router) as client:
        response = client.post(
            "/api/v1/monitoring/gateway-events",
            headers=authenticate("admin"),
            json={"events": [gateway_event().model_dump(mode="json")]},
        )
    assert response.json()["duplicates"] == 1
    assert monitoring.obs.collector.snapshot()["gateway"]["protected_requests"] == 0


def test_real_repository_parameterization_and_commit(monitoring, db_session):
    import asyncio

    from backend.app.repositories.telemetry_repo import persist_gateway_events

    event = gateway_event()
    db_session.execute.side_effect = None
    db_session.execute.return_value = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [event.event_id]))
    db_session.commit.side_effect = None
    assert asyncio.run(persist_gateway_events(db_session, [event])) == {event.event_id}
    statement = db_session.execute.call_args.args[0]
    sql = str(statement.compile())
    assert "ON CONFLICT" in sql and "DO NOTHING" in sql
    assert str(event.event_id) not in sql  # Bound parameters, never interpolated SQL.
    db_session.commit.assert_awaited_once()


def test_body_bound_before_json(monitoring, app_factory, authenticate):
    from fastapi.testclient import TestClient

    from backend.app.core.monitoring_boundary import MonitoringBodyLimitMiddleware

    app = app_factory(monitoring.router)
    app.add_middleware(MonitoringBodyLimitMiddleware)
    with TestClient(app) as client:
        response = client.post("/api/v1/monitoring/gateway-events", headers=authenticate("admin"), content=b"x" * 65537)
    assert response.status_code == 413


@pytest.mark.parametrize("role,expected", [("admin", 200), ("analyst", 403)])
def test_alert_configuration(monitoring, client_factory, authenticate, role, expected):
    with client_factory(monitoring.router) as client:
        response = client.put(
            "/api/v1/monitoring/alerts/rules",
            headers=authenticate(role),
            json={"rules": [{"name": "block_rate", "threshold": 0.9}]},
        )
    assert response.status_code == expected


def test_detection_instrumentation_separate_from_enforcement(
    monitoring, detection_results, detection_route, client_factory, security_modules, authenticate
):
    path, body, _ = detection_route
    body["request_id"] = "SYNTHETIC_PRIVATE"
    with client_factory(security_modules.detect.router) as client:
        response = client.post(
            path, json=body, headers={**authenticate("analyst"), "X-Request-ID": "SYNTHETIC_PRIVATE"}
        )
    assert response.status_code == 200
    data = monitoring.obs.collector.snapshot()
    assert data["detection"]["completed"] == 1
    assert data["detection"]["requests"] == 1
    assert data["gateway"]["protected_requests"] == 0
    assert "SYNTHETIC_PRIVATE" not in str(data)
    correlations = {e["correlation_id"] for e in data["events"]}
    assert len(correlations) == 1
    from uuid import UUID

    assert UUID(correlations.pop()).version == 4


def test_rollback_failure_does_not_leak(monitoring, client_factory, authenticate, monkeypatch, db_session):
    monkeypatch.setattr(monitoring, "persist_gateway_events", AsyncMock(side_effect=RuntimeError("SYNTHETIC_PRIVATE")))
    db_session.rollback.side_effect = RuntimeError("SYNTHETIC_PRIVATE")
    with client_factory(monitoring.router) as client:
        result = client.post(
            "/api/v1/monitoring/gateway-events",
            headers=authenticate("admin"),
            json={"events": [gateway_event().model_dump(mode="json")]},
        )
    assert result.status_code == 503 and "SYNTHETIC_PRIVATE" not in result.text


@pytest.mark.parametrize("same", [True, False])
def test_repository_existing_identity_requires_exact_payload(monitoring, db_session, same):
    import asyncio

    from backend.app.repositories.telemetry_repo import persist_gateway_events

    event = gateway_event()
    stored = event.model_dump(mode="json") if same else {"unsafe": "SYNTHETIC_PRIVATE"}
    db_session.execute.side_effect = [
        SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [])),
        SimpleNamespace(all=lambda: [(event.event_id, stored)]),
    ]
    db_session.commit.side_effect = None
    if same:
        assert asyncio.run(persist_gateway_events(db_session, [event])) == set()
        db_session.commit.assert_awaited_once()
    else:
        with pytest.raises(ValueError):
            asyncio.run(persist_gateway_events(db_session, [event]))
        db_session.commit.assert_not_called()


def test_repository_conflicting_batch_id_rejected_before_sql(monitoring, db_session):
    import asyncio

    from backend.app.repositories.telemetry_repo import persist_gateway_events

    event = gateway_event()
    different = event.model_copy(update={"correlation_id": uuid4()})
    with pytest.raises(ValueError):
        asyncio.run(persist_gateway_events(db_session, [event, different]))
    db_session.execute.assert_not_called()


@pytest.mark.parametrize("failure", ["not_ready", "inference", "persistence"])
def test_detection_failures_visible(
    monitoring, detection_results, client_factory, security_modules, authenticate, service_stub, repositories, failure
):
    if failure == "not_ready":
        service_stub.is_ready = False
    if failure == "inference":
        service_stub.detect.side_effect = RuntimeError("SYNTHETIC_PRIVATE")
    if failure == "persistence":
        repositories.history.persist_detection.side_effect = RuntimeError("SYNTHETIC_PRIVATE")
    with client_factory(security_modules.detect.router) as client:
        response = client.post("/api/v1/detect", headers=authenticate("analyst"), json={"query": "SYNTHETIC_PRIVATE"})
    assert response.status_code == {"not_ready": 503, "inference": 500, "persistence": 200}[failure]
    data = monitoring.obs.collector.snapshot()
    assert data["detection"]["failures"] == int(failure != "persistence")
    assert data["security"]["audit_failures"] == int(failure == "persistence")
    assert "SYNTHETIC_PRIVATE" not in str(data)


def test_valid_bounded_ingestion_and_optional_metrics_failure(monitoring, app_factory, authenticate, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app.core.monitoring_boundary import MonitoringBodyLimitMiddleware

    event = gateway_event()
    monkeypatch.setattr(monitoring, "persist_gateway_events", AsyncMock(return_value={event.event_id}))
    monkeypatch.setattr(
        monitoring.obs.collector, "record", lambda _: (_ for _ in ()).throw(RuntimeError("SYNTHETIC_PRIVATE"))
    )
    app = app_factory(monitoring.router)
    app.add_middleware(MonitoringBodyLimitMiddleware)
    with TestClient(app) as client:
        result = client.post(
            "/api/v1/monitoring/gateway-events",
            headers=authenticate("admin"),
            json={"events": [event.model_dump(mode="json")]},
        )
    assert result.status_code == 200 and result.json()["acknowledged"] is True
    assert monitoring.obs.collector.failures > 0


@pytest.mark.parametrize("origin", ["user", "anonymous", "service"])
def test_advisory_service_correlation_does_not_become_identity(monitoring, origin):
    supplied = uuid4()
    server = uuid4()
    req = SimpleNamespace(state=SimpleNamespace(detection_origin=origin, telemetry_id=server))
    monitoring.obs.service_correlation(req, str(supplied))
    monitoring.obs.emit("detection_received", request=req)
    event = monitoring.obs.collector.snapshot()["events"][0]
    assert event["correlation_id"] == str(supplied if origin == "service" else server)
    assert event["event_id"] not in {str(supplied), str(server)}


@pytest.mark.parametrize("decision", ["ALLOW", "MONITOR", "REVIEW", "BLOCK"])
def test_gateway_queue_to_authorized_monitoring_api(
    monitoring, client_factory, authenticate, monkeypatch, service_stub, decision
):
    import asyncio

    from sqlshield_gateway import Action, Protection, ProtectionDenied, Verdict
    from sqlshield_gateway.schemas import DecisionEnum
    from sqlshield_gateway.telemetry import EventQueue

    async def committed(db, events, **kwargs):
        return {event.event_id for event in events}

    monkeypatch.setattr(monitoring, "persist_gateway_events", AsyncMock(side_effect=committed))
    service_stub.get_readiness.return_value = SimpleNamespace(ready=False, components={})
    permitted = decision in {"ALLOW", "MONITOR"}
    verdict = Verdict(
        Action.PERMIT if permitted else (Action.HOLD if decision == "REVIEW" else Action.DENY),
        DecisionEnum(decision),
        "validated_decision",
        str(uuid4()),
    )
    detector = SimpleNamespace(
        settings=SimpleNamespace(emit_events=True, authorization_ttl=5),
        inspect=AsyncMock(return_value=verdict),
    )
    queue, executions = EventQueue(), []
    with client_factory(monitoring.router) as client:
        headers = authenticate("admin")

        async def run():
            guard = Protection(detector, event_sink=queue)
            request = object()
            try:
                async with guard.authorize(request, "SYNTHETIC_PRIVATE") as context:
                    await context.execute(request, lambda _: executions.append(1))
            except ProtectionDenied:
                assert not permitted

            async def deliver(events):
                result = client.post(
                    "/api/v1/monitoring/gateway-events",
                    headers=headers,
                    json={"events": [e.model_dump(mode="json") for e in events]},
                )
                assert result.status_code == 200
                return result.json()["acknowledged"]

            assert await queue.flush(deliver) == (2 if permitted else 1)

        asyncio.run(run())
        result = client.get("/api/v1/monitoring/summary", headers=headers)
    data = result.json()
    assert data["gateway"]["protected_requests"] == 1
    assert data["gateway"]["permitted"] == int(permitted)
    assert data["gateway"]["execution_succeeded"] == len(executions) == int(permitted)
    assert data["detection"]["completed"] == 0
    assert "SYNTHETIC_PRIVATE" not in result.text
