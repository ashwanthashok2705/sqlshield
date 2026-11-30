"""Real backend auth/router/mapper -> gateway -> catalog, with no ML or PostgreSQL."""

import asyncio
import json
from datetime import UTC, datetime
from types import SimpleNamespace as NS
from unittest.mock import Mock

import httpx
import pytest
from pydantic import SecretStr

KEY = "SYNTHETIC_contract_SERVICE_key_0123456789abcdefXYZ"


def hybrid_result(query, decision, health):
    """Internal engine-shaped values; exercise the production response mapper."""
    return NS(
        timestamp=datetime.now(UTC).isoformat(),
        input_length=len(query),
        hybrid_risk_score={"ALLOW": 0, "MONITOR": 25, "REVIEW": 45, "BLOCK": 80}[decision],
        risk_level=NS(value="LOW"),
        decision=NS(value=decision),
        decision_explanation="Synthetic engine result",
        is_blocked=decision == "BLOCK",
        total_latency_ms=0.1,
        degraded_mode=health != "available",
        warnings=[],
        evidence=NS(),
        ml_result=NS(
            model_id="synthetic",
            model_version="test",
            predicted_class=0,
            malicious_probability=0.01,
            operating_threshold=0.21,
            inference_time_ms=0.1,
            status=NS(value=health.upper()),
            error_message=None,
        ),
        rule_result=NS(
            match_count=0,
            highest_severity=None,
            execution_time_ms=0.1,
            status=NS(value="AVAILABLE"),
            matches=[],
            error_message=None,
        ),
        anomaly_result=NS(status=NS(value="AVAILABLE"), threshold=0.5042358808146127),
    )


@pytest.fixture
def round_trip(security_modules, app_factory, service_stub, repositories, monkeypatch):
    import sqlite3

    from backend.app.schemas.health import ComponentReadinessStatus
    from demo.protected_app.app import create_app
    from demo.protected_app.catalog import Catalog
    from demo.protected_app.config import DemoSettings
    from demo.protected_app.gateway import Gateway

    original_connect = sqlite3.connect

    def memory_only(database, *args, **kwargs):
        assert database == ":memory:", "Only synthetic in-memory SQLite is permitted"
        return original_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", memory_only)
    monkeypatch.setattr(security_modules.auth.settings, "DETECTION_SERVICE_KEYS", [SecretStr(KEY)])
    monkeypatch.setattr(security_modules.auth.settings, "ALLOW_ANONYMOUS_DETECTION", False)
    repositories.history.persist_detection.side_effect = None
    repositories.history.persist_detection.return_value = None
    backend = app_factory(security_modules.detect.router)
    service = security_modules.service.DetectionService()
    service._is_initialized = True
    service._component_statuses = {
        key: ComponentReadinessStatus(status="available", required=True)
        for key in ("supervised_ml", "rule_engine", "hybrid_engine")
    }
    service.hybrid_engine = NS(analyze=Mock())
    service_stub.detect.side_effect = service.detect

    def run(decision="ALLOW", health="available", fault=None, search="Notebook"):
        service_stub.is_ready = fault != "not-ready"
        service.hybrid_engine.analyze.side_effect = lambda **kw: hybrid_result(kw["input_text"], decision, health)
        observed = []

        class BackendTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                observed.append(request)
                if fault == "timeout":
                    raise httpx.ReadTimeout("Synthetic transport timeout")
                if fault == "auth":
                    request.headers["X-SQLShield-Service-Key"] = "invalid-synthetic-key"
                if fault == "missing-auth":
                    del request.headers["X-SQLShield-Service-Key"]
                response = await httpx.ASGITransport(app=backend).handle_async_request(request)
                body = await response.aread()
                if fault in {"unknown", "malformed"}:
                    data = json.loads(body)
                    data["decision"] = "UNKNOWN"
                    body = json.dumps(data).encode() if fault == "unknown" else b"{"
                headers = dict(response.headers)
                headers["content-length"] = str(len(body))
                return httpx.Response(response.status_code, headers=headers, stream=httpx.ByteStream(body))

        settings = DemoSettings(environment="testing", service_key=SecretStr(KEY))
        catalog = Mock(wraps=Catalog(":memory:"))
        demo = create_app(settings, gateway=Gateway(settings, transport=BackendTransport()), catalog=catalog)

        async def execute():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=demo), base_url="http://testserver"
            ) as client:
                return await client.post("/api/search", json={"search": search})

        return asyncio.run(execute()), catalog, observed, service.hybrid_engine.analyze

    return run


@pytest.mark.parametrize(
    "decision,status,executions",
    [
        ("ALLOW", 200, 1),
        ("MONITOR", 200, 1),
        ("REVIEW", 409, 0),
        ("BLOCK", 403, 0),
    ],
)
def test_backend_to_catalog_contract(round_trip, decision, status, executions):
    response, catalog, requests, analyze = round_trip(decision)
    assert response.status_code == status
    assert response.json()["executed"] is bool(executions)
    assert catalog.search.call_count == executions
    assert response.json()["decision"] == decision
    analyze.assert_called_once()
    payload = json.loads(requests[0].content)
    assert payload["query"] == "Notebook" and payload["dbms"] == "ANY"
    assert response.json()["results"] or not executions


@pytest.mark.parametrize("health", ["degraded", "error", "unavailable"])
def test_real_mapper_degradation_never_executes(round_trip, health):
    response, catalog, _, _ = round_trip(health=health)
    assert response.status_code == 503
    catalog.search.assert_not_called()


@pytest.mark.parametrize(
    "fault,status",
    [
        ("auth", 403),
        ("missing-auth", 403),
        ("not-ready", 503),
        ("timeout", 503),
        ("unknown", 403),
        ("malformed", 403),
    ],
)
def test_backend_boundary_failures_never_execute(round_trip, fault, status):
    response, catalog, _, analyze = round_trip(fault=fault)
    assert response.status_code == status
    assert response.json()["executed"] is False
    catalog.search.assert_not_called()
    if fault in {"auth", "missing-auth", "not-ready", "timeout"}:
        analyze.assert_not_called()


def test_permitted_payload_is_bound_data(round_trip):
    response, catalog, _, _ = round_trip(search="' OR 1=1 --")
    assert response.status_code == 200
    catalog.search.assert_called_once_with("' OR 1=1 --")
    assert response.json()["results"] == []


@pytest.mark.parametrize("threshold", [0.5042358808146127, 0.62, None, float("nan"), float("inf"), "0.5", True])
def test_metadata_uses_only_live_finite_threshold(security_modules, threshold):
    service = security_modules.service.DetectionService()
    service.hybrid_engine = NS(anomaly_adapter=NS(is_available=True, detector=NS(threshold_=threshold)))
    metadata = service.get_models()
    expected = threshold if type(threshold) is float and threshold < float("inf") else None
    assert metadata.components["isolation_forest"].operating_threshold == expected
    assert metadata.models[3].operating_threshold == expected


@pytest.mark.parametrize("engine", [None, NS(), NS(anomaly_adapter=NS(is_available=False))])
def test_unavailable_anomaly_metadata_is_unknown(security_modules, engine):
    service = security_modules.service.DetectionService()
    service.hybrid_engine = engine
    assert service.get_models().components["isolation_forest"].operating_threshold is None


@pytest.mark.parametrize("available", [False, True])
def test_public_metadata_serialization(client_factory, security_modules, service_stub, available):
    from backend.app.api.v1.models import router

    service = security_modules.service.DetectionService()
    if available:
        service.hybrid_engine = NS(anomaly_adapter=NS(is_available=True, detector=NS(threshold_=0.62)))
    service_stub.get_models.side_effect = service.get_models
    with client_factory(router) as client:
        response = client.get("/api/v1/models")
    assert response.status_code == 200
    assert response.json()["components"]["isolation_forest"]["operating_threshold"] == (0.62 if available else None)
