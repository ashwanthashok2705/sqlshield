import asyncio
import json
import logging
from typing import Annotated
from unittest.mock import Mock

import httpx
import pytest
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from examples.fastapi_gateway import create_app
from gateway_tests.conftest import KEY, PRIVATE, body_for, wire
from sqlshield_gateway import DetectionClient, EnforcementContext, Protection
from sqlshield_gateway.fastapi import protect_json


async def app_auth(request: Request):
    if request.headers.get("Authorization") != "Bearer synthetic-application-user":
        raise HTTPException(401, detail="Application authentication required")


AUTH = {"Authorization": "Bearer synthetic-application-user"}


@pytest.mark.parametrize(
    "decision,status,count", [("ALLOW", 200, 1), ("MONITOR", 200, 1), ("REVIEW", 409, 0), ("BLOCK", 403, 0)]
)
def test_example_preserves_app_auth_and_real_sql(decision, status, count, settings, monkeypatch):
    import examples.fastapi_gateway as example

    operation = Mock(wraps=example.search_catalog)
    monkeypatch.setattr(example, "search_catalog", operation)
    observed = []

    def handler(request):
        observed.append(request)
        assert "Authorization" not in request.headers
        assert request.headers["X-SQLShield-Service-Key"] == KEY
        return wire(body_for(request, decision))

    app = create_app(settings, app_auth, detector_transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        assert client.post("/search", json={"search": "Notebook"}).status_code == 401
        assert not observed
        result = client.post("/search", headers=AUTH, json={"search": "Notebook"})
    assert result.status_code == status
    assert operation.call_count == count
    if count:
        assert result.json()["results"] == [{"id": 1, "name": "Notebook"}]
    else:
        assert result.json()["detail"]["executed"] is False


@pytest.mark.parametrize(
    "payload",
    [{}, {"search": None}, {"search": True}, {"search": 1}, {"search": ""}, {"search": " "}, {"search": "x" * 9000}],
)
def test_input_rejected_before_detector(payload, settings):
    transport = httpx.MockTransport(Mock())
    with TestClient(create_app(settings, app_auth, detector_transport=transport)) as client:
        response = client.post("/search", headers=AUTH, json=payload)
    assert response.status_code in {403, 422}
    assert response.json()["detail"]["executed"] is False
    transport.handler.assert_not_called()


@pytest.mark.parametrize(
    "body,headers",
    [
        (b'{"search":"one","search":"two"}', {"Content-Type": "application/json"}),
        (b"{", {"Content-Type": "application/json"}),
        (b"\xff", {"Content-Type": "application/json"}),
        (b"[]", {"Content-Type": "application/json"}),
        (b"{}", {"Content-Type": "text/plain"}),
        (b'{"search":"x"}', {"Content-Type": "application/json", "Content-Encoding": "gzip"}),
        (b'{"search":"x","other":NaN}', {"Content-Type": "application/json"}),
    ],
)
def test_malformed_extraction_is_sanitized(body, headers, settings):
    handler = Mock()
    with TestClient(create_app(settings, app_auth, detector_transport=httpx.MockTransport(handler))) as client:
        response = client.post("/search", headers={**AUTH, **headers}, content=body)
    assert response.status_code == 422
    handler.assert_not_called()


def test_unknown_operation_result_is_not_claimed_unexecuted(settings, monkeypatch, caplog):
    import examples.fastapi_gateway as example

    operation = Mock(side_effect=RuntimeError(KEY + PRIVATE))
    monkeypatch.setattr(example, "search_catalog", operation)
    with (
        caplog.at_level(logging.DEBUG),
        TestClient(
            create_app(settings, app_auth, detector_transport=httpx.MockTransport(lambda r: wire(body_for(r))))
        ) as client,
    ):
        response = client.post("/search", headers=AUTH, json={"search": PRIVATE})
    assert response.status_code == 503
    assert response.json()["detail"]["executed"] is None
    operation.assert_called_once_with(PRIVATE)
    assert PRIVATE not in response.text + caplog.text and KEY not in response.text + caplog.text


def test_request_id_injection_never_enters_events(settings, caplog):
    with (
        caplog.at_level(logging.DEBUG),
        TestClient(
            create_app(settings, app_auth, detector_transport=httpx.MockTransport(lambda r: wire(body_for(r))))
        ) as client,
    ):
        response = client.post(
            "/search",
            headers={**AUTH, "X-Request-ID": PRIVATE + "a" * 5000},
            json={"search": PRIVATE + "\nFORGED_LOG_ENTRY"},
        )
    assert response.status_code == 200
    assert len(response.json()["correlation_id"]) == 36
    assert PRIVATE not in response.text + caplog.text and KEY not in response.text + caplog.text
    assert "FORGED_LOG_ENTRY" not in response.text + caplog.text


def test_concurrent_fastapi_request_isolation_and_shutdown(settings):
    events = []
    detector_ids = []
    executions = []

    def handler(request):
        detector_ids.append(json.loads(request.content)["request_id"])
        return wire(body_for(request))

    client = DetectionClient(settings, transport=httpx.MockTransport(handler))
    guard = Protection(client, event_sink=events.append)
    app = FastAPI(lifespan=guard.lifespan)
    dependency = protect_json(guard, field="input")

    @app.post("/operation")
    async def operation(request: Request, context: Annotated[EnforcementContext, Depends(dependency)]):
        async def protected(text):
            await asyncio.sleep(0)
            executions.append(text)
            return text

        return {"result": await context.execute(request, protected), "id": context.correlation_id}

    async def run():
        async with guard.lifespan(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as http:
                responses = await asyncio.gather(*(http.post("/operation", json={"input": str(n)}) for n in range(12)))
                assert all(r.status_code == 200 for r in responses)
                assert {r.json()["result"] for r in responses} == {str(n) for n in range(12)}
                assert len({r.json()["id"] for r in responses}) == 12
                assert not guard._grants
        assert not client.is_open

    asyncio.run(run())
    assert sorted(executions) == sorted(str(n) for n in range(12))
    assert {e.correlation_id for e in events} == set(detector_ids)


def test_dependency_override_is_trusted_di_not_http_bypass(settings):
    handler = Mock()
    app = create_app(settings, app_auth, detector_transport=httpx.MockTransport(handler))
    # Application auth still runs when SDK input parsing would otherwise succeed.
    app.dependency_overrides[app_auth] = lambda: (_ for _ in ()).throw(HTTPException(403, detail="Denied by app"))
    with TestClient(app) as client:
        assert client.post("/search", headers=AUTH, json={"search": "Notebook"}).status_code == 403
    handler.assert_not_called()


@pytest.mark.parametrize("mode", ["unknown", "timeout", "unavailable", "unexpected"])
def test_dependency_failure_never_invokes_sql(mode, settings, monkeypatch):
    import examples.fastapi_gateway as example

    operation = Mock()
    monkeypatch.setattr(example, "search_catalog", operation)

    def handler(request):
        if mode == "timeout":
            raise httpx.ReadTimeout(PRIVATE)
        if mode == "unexpected":
            raise RuntimeError(PRIVATE)
        if mode == "unavailable":
            return wire({}, status=503)
        body = body_for(request)
        body["decision"] = "UNKNOWN"
        return wire(body)

    with TestClient(create_app(settings, app_auth, detector_transport=httpx.MockTransport(handler))) as client:
        response = client.post("/search", headers=AUTH, json={"search": "Notebook"})
    assert response.status_code == (403 if mode == "unknown" else 503)
    assert response.json()["detail"]["executed"] is False
    operation.assert_not_called()


def test_bounded_body_stream_and_timeout(settings):
    calls = []

    async def run():
        client = DetectionClient(settings, transport=httpx.MockTransport(lambda r: calls.append(r)))
        guard = Protection(client)
        app = FastAPI(lifespan=guard.lifespan)
        dependency = protect_json(guard, field="input", max_body_bytes=100, body_timeout=0.01)

        @app.post("/op")
        async def operation(context: Annotated[EnforcementContext, Depends(dependency)]):
            pytest.fail("Invalid body must not enter handler")

        async def slow():
            yield b'{"input":"'
            await asyncio.sleep(0.1)
            yield b'x"}'

        async with guard.lifespan(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as http:
                for content in (b"x" * 101, slow()):
                    response = await http.post("/op", headers={"Content-Type": "application/json"}, content=content)
                    assert response.status_code == 422
                    assert len(response.json()["detail"]["correlation_id"]) == 36

    asyncio.run(run())
    assert not calls


def test_browser_supplied_allow_or_context_is_never_authorization(settings, monkeypatch):
    import examples.fastapi_gateway as example

    operation = Mock()
    monkeypatch.setattr(example, "search_catalog", operation)
    with TestClient(
        create_app(settings, app_auth, detector_transport=httpx.MockTransport(lambda r: wire(body_for(r, "BLOCK"))))
    ) as client:
        response = client.post(
            "/search",
            headers=AUTH,
            json={
                "search": "Notebook",
                "decision": "ALLOW",
                "outcome": "PERMIT",
                "is_blocked": False,
                "context": {"authorized": True, "decision": "ALLOW"},
            },
        )
    assert response.status_code == 403
    assert response.json()["detail"]["decision"] == "BLOCK"
    operation.assert_not_called()
