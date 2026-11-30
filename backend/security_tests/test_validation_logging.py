"""R4 regressions using synthetic markers and the guarded, database-free harness."""

import asyncio
import hashlib
import importlib
import json
import logging
from uuid import UUID

import pytest

MARKER = "R4_SYNTHETIC_PRIVATE_VALUE_91DF"


@pytest.fixture(params=[False, True], ids=["debug-off", "debug-on"])
def debug_mode(request, security_modules, monkeypatch, caplog):
    monkeypatch.setattr(security_modules.main.settings, "DEBUG", request.param)
    caplog.set_level(logging.DEBUG if request.param else logging.INFO, logger="sqlshield")
    return request.param


def application_records(caplog):
    return [record for record in caplog.records if record.name.startswith("sqlshield.")]


def assert_private_validation(response, caplog):
    assert response.status_code == 422
    body = response.json()
    assert set(body) == {"error", "request_id", "detail", "details"}
    assert body["error"] == "Validation Error"
    assert body["detail"] == body["details"]
    assert body["detail"]
    for detail in body["detail"]:
        assert set(detail) == {"field", "message", "type"}
        assert all(type(value) is str for value in detail.values())
    assert MARKER not in response.text
    for record in application_records(caplog):
        assert MARKER not in record.getMessage()
        assert MARKER not in repr(record.args)
        assert record.exc_info is None
    events = [record.args for record in application_records(caplog) if record.name == "sqlshield.main"]
    assert len(events) == 1
    event = events[0]
    assert event["event"] == "request_validation_failed"
    assert UUID(event["event_id"]).version == 4
    assert event["method"] in {"POST", "PATCH"}
    assert event["error_count"] == len(body["detail"])
    assert event["errors"]
    assert all(set(error) == {"field", "type"} for error in event["errors"])
    return event


@pytest.mark.parametrize(
    "method,path,payload",
    [
        pytest.param("POST", "/auth/login", {"username": "test-user", "password": MARKER * 10}, id="login-password"),
        pytest.param("POST", "/auth/login", {"password": MARKER}, id="missing-field-whole-body"),
        pytest.param("POST", "/auth/login", {"username": {MARKER: MARKER}, "password": MARKER}, id="login-wrong-type"),
        pytest.param("POST", "/auth/refresh", {"refresh_token": {"nested": [MARKER]}}, id="refresh-token"),
        pytest.param("POST", "/auth/refresh", {MARKER: MARKER}, id="refresh-missing-field"),
        pytest.param("POST", "/detect", {"query": MARKER * 300}, id="oversized-sql"),
        pytest.param("POST", "/detect", {"query": {"nested": MARKER}}, id="sql-wrong-type"),
        pytest.param("POST", "/detect", {"metadata": {MARKER: [MARKER]}}, id="sql-missing-query"),
        pytest.param("POST", "/detect", {"query": MARKER, "dbms": MARKER}, id="sql-enum"),
        pytest.param("POST", "/detect/batch", {"queries": {MARKER: MARKER}}, id="batch-wrong-type"),
        pytest.param("POST", "/explain", {"query": MARKER, "top_k": MARKER}, id="explanation-top-k"),
        pytest.param("POST", "/explain", {"query": MARKER * 300}, id="oversized-explanation"),
        pytest.param("POST", "/users", {"email": "safe@example.test", "password": MARKER}, id="user-create-missing"),
        pytest.param(
            "POST", "/users", {"username": "test-user", "email": MARKER, "password": MARKER}, id="user-email-message"
        ),
        pytest.param(
            "PATCH", "/users/00000000-0000-0000-0000-000000000001", {"password": MARKER * 10}, id="password-update"
        ),
        pytest.param(
            "PATCH", "/users/00000000-0000-0000-0000-000000000001", {"password": [MARKER]}, id="password-update-type"
        ),
    ],
)
def test_sensitive_validation_inputs(
    method,
    path,
    payload,
    debug_mode,
    client_factory,
    security_modules,
    authenticate,
    service_stub,
    caplog,
):
    users = importlib.import_module("backend.app.api.v1.users")
    headers = (
        authenticate("admin")
        if path.startswith(("/users", "/explain", "/detect"))
        else {"Authorization": f"Bearer {MARKER}"}
    )
    with client_factory(
        security_modules.auth_routes.router,
        security_modules.detect.router,
        security_modules.explain.router,
        users.router,
    ) as client:
        response = client.request(method, f"/api/v1{path}", json=payload, headers=headers)
    event = assert_private_validation(response, caplog)
    assert response.json()["request_id"] == response.headers["X-Request-ID"]
    assert event["route"].startswith("/api/v1/")
    assert event["errors_truncated"] is False
    service_stub.detect.assert_not_called()
    service_stub.detect_batch.assert_not_called()
    service_stub.explain.assert_not_called()


def test_nested_dictionary_keys_are_not_exposed(debug_mode, app_factory, caplog):
    from fastapi.testclient import TestClient
    from pydantic import BaseModel

    class NestedInput(BaseModel):
        metadata: dict[str, list[int]]

    app = app_factory()

    @app.post("/nested-probe")
    async def nested_probe(payload: NestedInput):
        raise AssertionError("Invalid payload must never reach the endpoint")

    with TestClient(app) as client:
        response = client.post("/nested-probe", json={"metadata": {MARKER: [MARKER, {MARKER: MARKER}]}})
    event = assert_private_validation(response, caplog)
    assert event["route"] == "/nested-probe"
    assert "[field]" in response.json()["detail"][0]["field"]
    assert "[index]" in response.json()["detail"][0]["field"]


def test_malformed_json_does_not_echo_body(debug_mode, client_factory, security_modules, caplog):
    with client_factory(security_modules.auth_routes.router) as client:
        response = client.post(
            "/api/v1/auth/login", content='{"password":"' + MARKER + '",', headers={"Content-Type": "application/json"}
        )
    event = assert_private_validation(response, caplog)
    assert event["errors"][0]["type"] == "json_invalid"
    assert response.json()["detail"][0]["message"] == "Invalid JSON"


@pytest.mark.parametrize(
    "suffix",
    ["\r\nforged-log-entry", "\n", "\t", " with spaces", "\x1b[31m", "/path", '"quoted"', "A" * 8192, "\xff"],
    ids=["crlf", "newline", "tab", "spaces", "ansi", "slash", "quotes", "oversized", "non-ascii"],
)
def test_unsafe_request_ids_are_replaced(suffix, debug_mode, client_factory, security_modules, caplog, authenticate):
    supplied = MARKER + suffix
    with client_factory(security_modules.explain.router) as client:
        response = client.post(
            "/api/v1/explain",
            json={"query": "SELECT 1", "top_k": 0},
            headers={**authenticate("analyst"), b"X-Request-ID": supplied.encode("latin-1")},
        )
    assert_private_validation(response, caplog)
    correlation = response.headers["X-Request-ID"]
    assert UUID(correlation).version == 4
    assert response.json()["request_id"] == correlation
    assert supplied != correlation
    assert MARKER not in str(response.headers)


@pytest.mark.parametrize("correlation", ["test-client-req-999", "legacy.trace_123:ABC", "A" * 64, "", None])
def test_legitimate_or_absent_request_ids(
    correlation, debug_mode, client_factory, security_modules, caplog, authenticate
):
    headers = {**authenticate("analyst"), **({"X-Request-ID": correlation} if correlation is not None else {})}
    with client_factory(security_modules.explain.router) as client:
        response = client.post("/api/v1/explain", json={"query": "SELECT 1", "top_k": 0}, headers=headers)
    event = assert_private_validation(response, caplog)
    accepted = response.headers["X-Request-ID"]
    if correlation:
        assert accepted == correlation
    else:
        assert UUID(accepted).version == 4
    assert response.json()["request_id"] == accepted
    assert event["request_id_hash"] == hashlib.sha256(accepted.encode("ascii")).hexdigest()
    assert "request_id" not in event


class NeverSerialize:
    def __repr__(self):
        raise AssertionError("Raw validation data must never be formatted")

    __str__ = __repr__


def test_hostile_error_objects_and_diagnostic_bounds(debug_mode, security_modules, caplog):
    from fastapi import Request
    from fastapi.exceptions import RequestValidationError
    from fastapi.routing import APIRoute

    from backend.app.core.request_logging import MAX_LOCATION_LENGTH, MAX_LOG_ERRORS, MAX_ROUTE_LENGTH

    request = Request(
        {
            "type": "http",
            "method": MARKER,
            "path": "/" + MARKER,
            "query_string": MARKER.encode(),
            "headers": [(b"authorization", MARKER.encode())],
            "route": APIRoute("/safe/{user_id}", lambda: None),
        }
    )
    request.state.request_id = MARKER + "\n"
    errors = [
        {
            "type": "value_error" if index % 2 else MARKER * 100,
            "loc": ("body", "metadata", MARKER * 100, NeverSerialize(), 10**300, "password", MARKER),
            "msg": NeverSerialize(),
            "ctx": {MARKER: NeverSerialize()},
            "input": NeverSerialize(),
        }
        for index in range(100)
    ]
    response = asyncio.run(security_modules.main.validation_exception_handler(request, RequestValidationError(errors)))
    body = json.loads(response.body)
    assert response.status_code == 422
    assert len(body["detail"]) == 100  # Response still reports all validation errors.
    assert MARKER not in response.body.decode()
    assert UUID(body["request_id"]).version == 4
    record = application_records(caplog)[-1]
    assert record.exc_info is None
    event = record.args
    assert event["error_count"] == 100
    assert event["errors_truncated"] is True
    assert len(event["errors"]) == MAX_LOG_ERRORS
    assert event["method"] == "OTHER"
    assert event["route"] == "/safe/{user_id}"
    assert len(event["route"]) <= MAX_ROUTE_LENGTH
    assert all(len(error["field"]) <= MAX_LOCATION_LENGTH for error in event["errors"])
    assert all(error["type"] == "value_error" for error in event["errors"])
    assert len(record.getMessage()) < 5000
    assert MARKER not in record.getMessage()


def test_unmatched_or_oversized_route_never_uses_raw_path(debug_mode, security_modules, caplog):
    from fastapi import Request
    from fastapi.exceptions import RequestValidationError
    from fastapi.routing import APIRoute

    for route in (None, APIRoute("/" + "A" * 200, lambda: None)):
        request = Request({"type": "http", "method": "POST", "path": "/" + MARKER, "headers": [], "route": route})
        asyncio.run(security_modules.main.validation_exception_handler(request, RequestValidationError([])))
        assert application_records(caplog)[-1].args["route"] == "<unmatched>"
    assert all(MARKER not in record.getMessage() for record in application_records(caplog))


def test_generic_exception_does_not_log_message_or_traceback(debug_mode, app_factory, caplog):
    from fastapi.testclient import TestClient

    app = app_factory()

    @app.get("/failure-probe")
    async def failure_probe():
        raise RuntimeError(MARKER)

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/failure-probe")
    assert response.status_code == 500
    body = response.json()
    assert set(body) == {"error", "request_id", "message"}
    assert body["error"] == "Internal Server Error"
    assert MARKER not in response.text
    records = application_records(caplog)
    assert len(records) == 1
    assert records[0].exc_info is None
    assert MARKER not in records[0].getMessage()
    assert records[0].args["event"] == "request_failed"


def test_successful_request_keeps_correlation_and_timing(app_factory, caplog):
    from fastapi.testclient import TestClient

    app = app_factory()

    @app.get("/success-probe")
    async def success_probe():
        return {"status": "ok"}

    with TestClient(app) as client:
        response = client.get("/success-probe", headers={"X-Request-ID": "test-client-req-999"})
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Request-ID"] == "test-client-req-999"
    assert float(response.headers["X-Process-Time-Ms"]) >= 0
    assert not application_records(caplog)
