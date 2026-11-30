"""Real HTTP client logic via MockTransport; execution spies plus real memory SQLite."""

import asyncio
import json
import logging
import ssl
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from backend.app.schemas.detection import DetectionResponse
from demo.protected_app.app import create_app
from demo.protected_app.catalog import SEARCH_SQL, Catalog
from demo.protected_app.config import DemoConfigurationError, DemoSettings
from demo.protected_app.gateway import Action, Gateway, TransportLogFilter, Verdict

KEY = "SYNTHETIC_demo_SERVICE_credential_0123456789abcdefXYZ"
PRIVATE = "SYNTHETIC_SQL_PASSWORD_TOKEN_PRIVATE"


@pytest.fixture
def settings():
    return DemoSettings(environment="testing", service_key=SecretStr(KEY))


def detector_body(request, decision="ALLOW"):
    payload = json.loads(request.content)
    return DetectionResponse(
        request_id=payload["request_id"],
        timestamp=datetime.now(UTC),
        status="success",
        input_length=len(payload["query"]),
        hybrid_risk_score=0.0,
        risk_level="LOW",
        decision=decision,
        decision_explanation="Synthetic mocked detector outcome",
        is_blocked=decision == "BLOCK",
        total_latency_ms=0.0,
        degraded_mode=False,
        evidence={},
        ml_result={
            "model_id": "stub",
            "model_version": "stub",
            "predicted_class": 0,
            "malicious_probability": 0.01,
            "confidence": 0.99,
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
    ).model_dump(mode="json")


def wire_response(body, status=200, headers=None):
    if not isinstance(body, bytes):
        body = json.dumps(body, separators=(",", ":")).encode()
    return httpx.Response(
        status, stream=httpx.ByteStream(body), headers={"Content-Type": "application/json", **(headers or {})}
    )


@pytest.mark.parametrize(
    "decision,expected,status",
    [
        ("ALLOW", "PERMIT", 200),
        ("MONITOR", "PERMIT", 200),
        ("REVIEW", "HOLD", 409),
        ("BLOCK", "DENY", 403),
    ],
)
def test_decisions_gate_execution(decision, expected, status, settings, caplog):
    calls = []

    def handler(request):
        calls.append(request)
        assert request.url.path == "/api/v1/detect"
        assert request.headers["X-SQLShield-Service-Key"] == KEY
        assert "Authorization" not in request.headers
        return wire_response(detector_body(request, decision))

    catalog = Mock(spec=Catalog)
    catalog.search.return_value = [{"id": 1, "name": "Notebook", "price": 5.0}]
    gateway = Gateway(settings, transport=httpx.MockTransport(handler))
    with caplog.at_level(logging.DEBUG), TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        response = client.post("/api/search", json={"search": "Notebook"})
    assert response.status_code == status
    assert response.json()["decision"] == decision
    assert response.json()["outcome"] == expected
    assert response.json()["executed"] is (expected == "PERMIT")
    assert len(calls) == 1
    if expected == "PERMIT":
        catalog.search.assert_called_once_with("Notebook")
        assert response.json()["results"] == catalog.search.return_value
    else:
        catalog.search.assert_not_called()
        assert response.json()["results"] == []
    assert KEY not in caplog.text + response.text + str(response.headers)
    event = next(r.args for r in caplog.records if r.name == "sqlshield.demo")
    assert event["monitoring"] is (decision == "MONITOR")


INVALID_CASES = [
    "unknown-decision",
    "missing-decision",
    "alias-decision",
    "blocked-flag",
    "status-error",
    "degraded-mode",
    "ml-degraded",
    "rules-unavailable",
    "ml-error",
    "unknown-health",
    "missing-health",
    "missing-component",
    "missing-degraded",
    "boolean-string",
    "number-string",
    "wrong-request-id",
    "wrong-input-length",
    "stale-response",
    "future-response",
    "naive-timestamp",
    "score-nan",
    "score-infinity",
    "score-range",
    "prediction-alias",
    "probability-alias",
    "score-alias",
    "length-alias",
    "negative-count",
    "probability-range",
    "error-on-healthy",
    "unknown-field",
    "nested-unknown-field",
    "warning",
    "optional-degraded",
    "optional-active",
    "optional-weight",
    "malformed-json",
    "array-body",
    "duplicate-key",
    "extra-batch",
    "truncated",
    "oversized",
    "wrong-content-type",
    "compressed",
    "empty-body",
]


def corrupt(body, case):
    if case == "unknown-decision":
        body["decision"] = "FUTURE_ALLOW"
    elif case == "missing-decision":
        del body["decision"]
    elif case == "alias-decision":
        body["final_decision"] = "BLOCK"
    elif case == "blocked-flag":
        body["is_blocked"] = True
    elif case == "status-error":
        body["status"] = "error"
    elif case == "degraded-mode":
        body["degraded_mode"] = True
    elif case == "ml-degraded":
        body["ml_result"]["status"] = "degraded"
    elif case == "rules-unavailable":
        body["rule_result"]["status"] = "unavailable"
    elif case == "ml-error":
        body["ml_result"]["status"] = "error"
    elif case == "unknown-health":
        body["ml_result"]["status"] = "UP"
    elif case == "missing-health":
        del body["ml_result"]["status"]
    elif case == "missing-component":
        del body["rule_result"]
    elif case == "missing-degraded":
        del body["degraded_mode"]
    elif case == "boolean-string":
        body["degraded_mode"] = "false"
    elif case == "number-string":
        body["input_length"] = str(body["input_length"])
    elif case == "wrong-request-id":
        body["request_id"] = "replayed-id"
    elif case == "wrong-input-length":
        body["input_length"] += 1
    elif case == "stale-response":
        body["timestamp"] = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    elif case == "future-response":
        body["timestamp"] = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    elif case == "naive-timestamp":
        body["timestamp"] = "2026-01-01T00:00:00"
    elif case == "score-nan":
        body["hybrid_risk_score"] = float("nan")
    elif case == "score-infinity":
        body["hybrid_risk_score"] = float("inf")
    elif case == "score-range":
        body["hybrid_risk_score"] = -1
    elif case == "prediction-alias":
        body["ml_result"]["prediction"] = 1
    elif case == "probability-alias":
        body["ml_result"]["probability"] = 0.5
    elif case == "score-alias":
        body["risk_score"] = 99
    elif case == "length-alias":
        body["query_length"] = 999
    elif case == "negative-count":
        body["rule_result"]["match_count"] = -1
    elif case == "probability-range":
        body["ml_result"]["malicious_probability"] = 2.0
    elif case == "error-on-healthy":
        body["ml_result"]["error_message"] = PRIVATE
    elif case == "unknown-field":
        body["pretend_authorized"] = True
    elif case == "nested-unknown-field":
        body["ml_result"]["pretend_healthy"] = True
    elif case == "warning":
        body["warnings"] = [PRIVATE]
    elif case.startswith("optional-"):
        body["anomaly_result"] = {
            "model_id": "stub",
            "model_version": "stub",
            "is_anomaly": False,
            "raw_score": 0.0,
            "anomaly_score": 0.0,
            "normalized_score": 0.0,
            "threshold": 0.5,
            "inference_time_ms": 0.0,
            "status": "degraded" if case == "optional-degraded" else "available",
            "observation_mode": case != "optional-active",
            "weight": 1.0 if case == "optional-weight" else 0.0,
        }
    elif case == "malformed-json":
        return b'{"password":"' + PRIVATE.encode()
    elif case == "array-body":
        return []
    elif case == "duplicate-key":
        return json.dumps(body).replace('"decision": "ALLOW"', '"decision": "BLOCK", "decision": "ALLOW"').encode()
    elif case == "extra-batch":
        return {"results": [body], "successful_count": 1}
    elif case == "oversized":
        return (PRIVATE * 10000).encode()
    elif case == "empty-body":
        return b""
    return body


@pytest.mark.parametrize("case", INVALID_CASES)
def test_invalid_or_degraded_response_never_executes(case, settings, caplog):
    def handler(request):
        headers = {}
        if case == "truncated":
            headers["Content-Length"] = "99999"
        if case == "wrong-content-type":
            headers["Content-Type"] = "text/html"
        if case == "compressed":
            headers["Content-Encoding"] = "gzip"
        return wire_response(corrupt(detector_body(request), case), headers=headers)

    catalog = Mock(spec=Catalog)
    gateway = Gateway(settings, transport=httpx.MockTransport(handler))
    with caplog.at_level(logging.DEBUG), TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        response = client.post("/api/search", json={"search": "Notebook"})
    assert response.status_code in {403, 503}
    assert response.json()["outcome"] in {"DENY", "UNAVAILABLE"}
    assert response.json()["results"] == [] and response.json()["executed"] is False
    catalog.search.assert_not_called()
    assert KEY not in caplog.text + response.text
    assert PRIVATE not in caplog.text + response.text


@pytest.mark.parametrize("status", [201, 204, 301, 302, 307, 400, 401, 403, 404, 422, 429, 500, 503, 504])
def test_http_failure_never_executes_or_retries(status, settings, caplog):
    calls = []

    def handler(request):
        calls.append(request)
        return wire_response({"detail": PRIVATE}, status=status, headers={"Location": "https://untrusted.invalid/"})

    catalog = Mock(spec=Catalog)
    with TestClient(
        create_app(settings, gateway=Gateway(settings, transport=httpx.MockTransport(handler)), catalog=catalog)
    ) as client:
        response = client.post("/api/search", json={"search": "Notebook"})
    assert response.status_code == (503 if status >= 500 else 403)
    assert response.json()["executed"] is False
    catalog.search.assert_not_called()
    assert len(calls) == 1
    assert KEY not in caplog.text + response.text and PRIVATE not in response.text


@pytest.mark.parametrize("failure", ["connect", "timeout", "tls", "truncated", "total-deadline"])
def test_transport_failure_never_executes(failure, settings, caplog):
    async def handler(request):
        if failure == "total-deadline":
            await asyncio.sleep(0.2)
        exceptions = {
            "connect": httpx.ConnectError(PRIVATE),
            "timeout": httpx.ReadTimeout(PRIVATE),
            "tls": ssl.SSLError(PRIVATE),
            "truncated": httpx.RemoteProtocolError(PRIVATE),
        }
        raise exceptions.get(failure, httpx.ConnectError(PRIVATE))

    settings = settings.model_copy(update={"total_timeout": 0.03, "connect_timeout": 0.01})
    catalog = Mock(spec=Catalog)
    with TestClient(
        create_app(settings, gateway=Gateway(settings, transport=httpx.MockTransport(handler)), catalog=catalog)
    ) as client:
        response = client.post("/api/search", json={"search": "Notebook"})
    assert response.status_code == 503 and response.json()["executed"] is False
    catalog.search.assert_not_called()
    assert PRIVATE not in response.text + caplog.text


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"search": ""},
        {"search": " "},
        {"search": 42},
        {"search": "a" * 257},
        {"search": "x\n"},
        {"search": "Notebook", "query": "SELECT 1"},
        {"search": [PRIVATE]},
    ],
)
def test_input_validation_never_contacts_detector_or_database(payload, settings):
    gateway, catalog = Mock(spec=Gateway), Mock(spec=Catalog)
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        response = client.post("/api/search", json=payload)
    assert response.status_code == 422
    gateway.inspect.assert_not_called()
    catalog.search.assert_not_called()
    assert PRIVATE not in response.text


@pytest.mark.parametrize("kind", ["oversized", "chunked", "bad-json", "content-type", "compressed"])
def test_request_boundary(kind, settings):
    gateway, catalog = Mock(spec=Gateway), Mock(spec=Catalog)
    headers = {"Content-Type": "application/json"}
    body = b'{"search":"x"}'
    if kind == "oversized":
        body = b"x" * 2049
    elif kind == "chunked":
        body = iter([b"x" * 1024, b"x" * 1025])
    elif kind == "bad-json":
        body = b'{"search":'
    elif kind == "content-type":
        headers["Content-Type"] = "text/plain"
    else:
        headers["Content-Encoding"] = "gzip"
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        response = client.post("/api/search", content=body, headers=headers)
    assert (
        response.status_code
        == {"oversized": 413, "chunked": 413, "bad-json": 422, "content-type": 415, "compressed": 415}[kind]
    )
    gateway.inspect.assert_not_called()
    catalog.search.assert_not_called()


@pytest.mark.parametrize(
    "overrides",
    [
        {"service_key": ""},
        {"service_key": " " * 50},
        {"service_key": "short"},
        {"service_key": "x" * 50},
        {"api_url": "http://remote.invalid/api/v1"},
        {"api_url": "https://user:password@host/api/v1"},
        {"api_url": "https://host/api/v1?key=private"},
        {"api_url": "https://host:bad/api/v1"},
        {"database": "postgresql://production.invalid/live"},
        {"database": "../outside.sqlite3"},
        {"database": "normal.db"},
        {"host": "0.0.0.0"},
        {"host": "::1"},
        {"environment": "production"},
        {"connect_timeout": 5, "total_timeout": 1},
    ],
)
def test_bad_configuration_fails_closed(overrides):
    with pytest.raises((DemoConfigurationError, ValidationError)):
        DemoSettings(
            service_key=KEY, **{k: v for k, v in overrides.items() if k != "service_key"}
        ) if "service_key" not in overrides else DemoSettings(**overrides)


def test_missing_service_key_no_fallback(monkeypatch):
    for name in list(__import__("os").environ):
        if name.startswith("DEMO_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("DATABASE_URL", "postgresql://production.invalid/live")
    with pytest.raises(DemoConfigurationError):
        DemoSettings.from_environment()


def test_sqlite_is_parameterized_and_disposable(monkeypatch, settings):
    import sqlite3

    original_connect = sqlite3.connect
    statements = []

    class SpyConnection(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            statements.append((sql, parameters))
            return super().execute(sql, parameters)

    def connect(database, *args, **kwargs):
        assert database == ":memory:"
        return original_connect(database, *args, factory=SpyConnection, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    catalog = Catalog(settings.database_path)
    assert catalog.search("Notebook")[0]["name"] == "Notebook"
    payload = "' OR 1=1; DROP TABLE products; --"
    assert catalog.search(payload) == []
    assert catalog.search("%") == []
    assert catalog.search("Notebook")[0]["name"] == "Notebook"
    searches = [(sql, params) for sql, params in statements if sql.startswith("SELECT")]
    assert all(sql == SEARCH_SQL for sql, _ in searches)
    assert payload not in " ".join(sql for sql, _ in statements)
    assert searches[1][1] == ("%" + payload + "%", 20)


def test_ui_and_errors_never_expose_keys(settings, caplog):
    catalog = Mock(spec=Catalog)
    catalog.search.side_effect = RuntimeError(KEY + PRIVATE)
    gateway = Gateway(settings, transport=httpx.MockTransport(lambda request: wire_response(detector_body(request))))
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog), raise_server_exceptions=False) as client:
        for path in ("/", "/static/demo.js", "/static/demo.css"):
            response = client.get(path)
            assert response.status_code == 200 and KEY not in response.text
            assert response.headers["Cache-Control"] == "no-store"
        response = client.post("/api/search", json={"search": "Notebook"})
    assert response.status_code == 503
    assert KEY not in response.text + caplog.text and PRIVATE not in response.text + caplog.text
    script = (Path(__file__).parents[1] / "static/demo.js").read_text()
    assert "innerHTML" not in script and "textContent" in script
    assert "X-SQLShield-Service-Key" not in script


def test_logging_filter_never_formats_headers_or_exceptions(settings):
    record = logging.LogRecord("httpcore.http11", logging.DEBUG, "", 0, KEY, (PRIVATE,), None)
    record.exc_text = KEY
    assert TransportLogFilter().filter(record)
    assert KEY not in logging.Formatter().format(record)
    assert PRIVATE not in logging.Formatter().format(record)
    assert KEY not in repr(settings) + settings.model_dump_json()


def test_no_main_backend_or_ml_startup_and_guards_active(isolation_guard):
    import socket
    import sqlite3

    import joblib
    import psycopg2

    assert "backend.app.main" not in sys.modules
    assert not any(name == "ml" or name.startswith("ml.") for name in sys.modules)
    for attempt in (
        lambda: sqlite3.connect("not-created.sqlite3"),
        lambda: psycopg2.connect(),
        lambda: socket.create_connection(("database.invalid", 5432)),
        lambda: joblib.load("never.joblib"),
    ):
        with pytest.raises(isolation_guard.error_type):
            attempt()


@pytest.mark.parametrize("decision", ["ALLOW", "MONITOR"])
def test_complete_mocked_detector_to_real_sqlite_flow(decision, settings):
    catalog = Catalog(":memory:")
    spy = Mock(wraps=catalog.search)
    catalog.search = spy
    gateway = Gateway(
        settings, transport=httpx.MockTransport(lambda request: wire_response(detector_body(request, decision)))
    )
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        response = client.post("/api/search", json={"search": "Notebook"})
    assert response.status_code == 200
    assert response.json()["results"] == [{"id": 1, "name": "Notebook", "price": 5.0}]
    spy.assert_called_once_with("Notebook")


@pytest.mark.parametrize("decision", ["REVIEW", "BLOCK", None])
def test_route_rejects_inconsistent_internal_permission(decision, settings):
    gateway, catalog = Mock(spec=Gateway), Mock(spec=Catalog)
    gateway.settings = Gateway(settings).settings  # Concrete admission config; no network opened.
    from unittest.mock import AsyncMock

    gateway.inspect = AsyncMock(return_value=Verdict(Action.PERMIT, decision, "synthetic"))
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        response = client.post("/api/search", json={"search": "Notebook"})
    assert response.status_code == 403 and response.json()["executed"] is False
    catalog.search.assert_not_called()


@pytest.mark.parametrize(
    "field,value",
    [
        ("evaluation_time_ms", -1),
        ("evaluation_time_ms", float("nan")),
        ("evaluation_time_ms", float("inf")),
        ("match_count", 1),
        ("matched", True),
        ("is_malicious", True),
    ],
)
def test_inconsistent_rule_metadata_cannot_permit(field, value, settings):
    def handler(request):
        body = detector_body(request)
        body["rule_result"][field] = value
        return wire_response(body)

    catalog = Mock(spec=Catalog)
    with TestClient(
        create_app(settings, gateway=Gateway(settings, transport=httpx.MockTransport(handler)), catalog=catalog)
    ) as client:
        assert client.post("/api/search", json={"search": "Notebook"}).status_code == 403
    catalog.search.assert_not_called()


def test_body_stream_total_deadline_and_truncation(settings):
    class SlowStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"{"
            await asyncio.sleep(0.2)
            yield b"}"

    gateway = Gateway(
        settings.model_copy(update={"total_timeout": 0.03, "connect_timeout": 0.01}),
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, headers={"Content-Type": "application/json"}, stream=SlowStream())
        ),
    )
    catalog = Mock(spec=Catalog)
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        assert client.post("/api/search", json={"search": "Notebook"}).status_code == 503
    catalog.search.assert_not_called()


def test_untrusted_host_never_calls_detector(settings):
    gateway, catalog = Mock(spec=Gateway), Mock(spec=Catalog)
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        assert (
            client.post("/api/search", json={"search": "Notebook"}, headers={"Host": "attacker.invalid"}).status_code
            == 400
        )
    gateway.inspect.assert_not_called()
    catalog.search.assert_not_called()


def test_explicit_demo_environment_never_reuses_backend_database(monkeypatch):
    for name in list(__import__("os").environ):
        if name.startswith("DEMO_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("DEMO_SERVICE_KEY", KEY)
    monkeypatch.setenv("DATABASE_URL", "postgresql://production.invalid/live")
    settings = DemoSettings.from_environment()
    assert settings.database_path == ":memory:"
    assert settings.host == "127.0.0.1"


@pytest.mark.parametrize("body", [b"\xff", b"[" * 1500 + b"]" * 1500, b'{"score":1e999}', b"{}"])
def test_untrusted_json_cannot_permit(body, settings):
    catalog = Mock(spec=Catalog)
    gateway = Gateway(settings, transport=httpx.MockTransport(lambda request: wire_response(body)))
    with TestClient(create_app(settings, gateway=gateway, catalog=catalog)) as client:
        assert client.post("/api/search", json={"search": "Notebook"}).status_code == 403
    catalog.search.assert_not_called()


def test_response_aliases_do_not_require_score_decision_reconstruction(settings):
    def handler(request):
        body = detector_body(request, "MONITOR")
        body["final_decision"] = body["decision"]
        body["risk_score"] = body["hybrid_risk_score"]
        body["query_length"] = body["input_length"]
        return wire_response(body)

    catalog = Mock(spec=Catalog)
    catalog.search.return_value = []
    with TestClient(
        create_app(settings, gateway=Gateway(settings, transport=httpx.MockTransport(handler)), catalog=catalog)
    ) as client:
        assert client.post("/api/search", json={"search": "Notebook"}).status_code == 200
    catalog.search.assert_called_once()
