import asyncio
import json
import logging
import ssl
from unittest.mock import Mock

import httpx
import pytest
from pydantic import SecretStr

from gateway_tests.conftest import KEY, PRIVATE, body_for, wire
from sqlshield_gateway import (
    Action,
    ClientLifecycleError,
    DetectionClient,
    FailureCategory,
    GatewayConfigurationError,
    GatewaySettings,
)


def inspect(settings, handler, text="Notebook"):
    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(handler)) as client:
            return await client.inspect(text)

    return asyncio.run(run())


@pytest.mark.parametrize("status", [201, 204, 301, 302, 307, 308, 400, 401, 403, 404, 422, 429, 500, 503, 504])
def test_http_errors_no_retry_or_redirect(status, settings, caplog):
    handler = Mock(return_value=wire({"detail": PRIVATE}, status=status, headers={"Location": "https://evil.invalid/"}))
    with caplog.at_level(logging.DEBUG):
        result = inspect(settings, handler)
    assert result.action is (Action.UNAVAILABLE if status >= 500 else Action.DENY)
    assert result.failure is (FailureCategory.AUTHENTICATION if status in {401, 403} else FailureCategory.HTTP_ERROR)
    handler.assert_called_once()
    assert PRIVATE not in caplog.text and KEY not in caplog.text


@pytest.mark.parametrize(
    "failure", [httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError, ssl.SSLError, RuntimeError]
)
def test_failures_are_sanitized(failure, settings, caplog):
    def handler(request):
        raise failure(KEY + PRIVATE)

    with caplog.at_level(logging.DEBUG):
        result = inspect(settings, handler)
    assert result.action is Action.UNAVAILABLE
    assert KEY not in repr(result) + caplog.text and PRIVATE not in repr(result) + caplog.text


@pytest.mark.parametrize("value", [None, 1, True, b"SQL", [], "", " ", "x" * 8193, "\ud800"])
def test_bad_input_never_calls_detector(value, settings):
    handler = Mock()
    result = inspect(settings, handler, value)
    assert result.action is Action.DENY
    handler.assert_not_called()


@pytest.mark.parametrize(
    "overrides,text",
    [
        ({"max_input_bytes": 3}, "😀"),
        ({"max_request_bytes": 256}, '"' * 200),
    ],
)
def test_request_byte_budgets(overrides, text, settings):
    handler = Mock()
    result = inspect(settings.model_copy(update=overrides), handler, text)
    assert result.failure is FailureCategory.INVALID_INPUT
    handler.assert_not_called()


def test_pool_lifecycle_and_correlation(settings, monkeypatch):
    original = httpx.AsyncClient
    constructor = Mock(wraps=original)
    monkeypatch.setattr(httpx, "AsyncClient", constructor)
    requests = []

    class Transport(httpx.MockTransport):
        closed = 0

        async def aclose(self):
            self.closed += 1

    def handler(request):
        requests.append(request)
        assert request.headers["X-SQLShield-Service-Key"] == KEY
        assert "Authorization" not in request.headers
        assert KEY not in str(request.url)
        return wire(body_for(request))

    transport = Transport(handler)

    async def run():
        client = DetectionClient(settings, transport=transport)
        assert (await client.inspect("Notebook")).failure is FailureCategory.LIFECYCLE
        async with client:
            assert client.is_open
            results = await asyncio.gather(*(client.inspect("Notebook") for _ in range(3)))
            assert all(r.action is Action.PERMIT for r in results)
            assert len({r.correlation_id for r in results}) == 3
            with pytest.raises(RuntimeError, match="lifecycle"):
                await client.__aenter__()
        assert not client.is_open and transport.closed == 1
        assert (await client.inspect("Notebook")).failure is FailureCategory.LIFECYCLE
        with pytest.raises(RuntimeError, match="lifecycle"):
            await client.__aenter__()

    asyncio.run(run())
    constructor.assert_called_once()
    assert constructor.call_args.kwargs["verify"] is True
    assert constructor.call_args.kwargs["trust_env"] is False
    assert constructor.call_args.kwargs["follow_redirects"] is False
    assert all(json.loads(r.content)["dbms"] == "ANY" for r in requests)


def test_total_stream_deadline(settings):
    class Slow(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"{"
            await asyncio.sleep(0.05)
            yield b"}"

    result = inspect(
        settings.model_copy(update={"connect_timeout": 0.01, "response_timeout": 0.02}),
        lambda r: httpx.Response(200, headers={"Content-Type": "application/json"}, stream=Slow()),
    )
    assert result.action is Action.UNAVAILABLE and result.failure is FailureCategory.TIMEOUT


@pytest.mark.parametrize(
    "headers",
    [
        {"Content-Encoding": "gzip"},
        {"Content-Type": "text/html"},
        {"Content-Length": "9999999"},
        {"Content-Length": "not-a-number"},
    ],
)
def test_invalid_http_metadata(headers, settings):
    assert inspect(settings, lambda r: wire(body_for(r), headers=headers)).action is not Action.PERMIT


def test_oversized_response_stream(settings):
    result = inspect(settings, lambda r: wire(b"x" * (settings.max_response_bytes + 1)))
    assert result.action is Action.DENY


@pytest.mark.parametrize(
    "overrides",
    [
        {"endpoint": "http://remote.invalid/api/v1/detect"},
        {"endpoint": "https://remote.invalid/api/v1/detect"},
        {"endpoint": "http://127.0.0.1/api/v1/detect", "transport_security": "verified_https"},
        {"endpoint": "https://user:password@example.invalid/detect", "transport_security": "verified_https"},
        {"endpoint": "http://127.0.0.1/detect?key=PRIVATE"},
        {"endpoint": "http://127.0.0.1/detect#fragment"},
        {"endpoint": "http://127.0.0.1/a/../detect"},
        {"endpoint": "http://127.0.0.1:99999/detect"},
        {"endpoint": "http://127.0.0.1/detect\n"},
        {"endpoint": "file:///detect"},
        {"endpoint": "http://[broken/detect"},
        {"service_key": SecretStr("")},
        {"service_key": SecretStr("a" * 43)},
        {"service_key": SecretStr("invalid-key")},
        {"connect_timeout": 4.0},
        {"response_timeout": float("inf")},
        {"response_timeout": float("nan")},
        {"response_timeout": 31.0},
        {"max_connections": 1},
        {"max_request_bytes": 1000000},
        {"max_input_chars": 8193},
        {"max_input_chars": True},
        {"authorization_ttl": 31.0},
        {"verify": False},
    ],
)
def test_configuration_fails_without_secrets(overrides, settings):
    values = {name: getattr(settings, name) for name in GatewaySettings.model_fields}
    values.update(overrides)
    with pytest.raises(GatewayConfigurationError) as caught:
        GatewaySettings(**values)
    assert KEY not in str(caught.value) and "password" not in str(caught.value)
    # Trusted Pydantic bypass APIs cannot inject an unchecked configuration.
    with pytest.raises(GatewayConfigurationError):
        DetectionClient(settings.model_copy(update=overrides))


def test_missing_credentials_and_explicit_https(settings):
    with pytest.raises(GatewayConfigurationError):
        GatewaySettings(endpoint=settings.endpoint)
    secure = GatewaySettings(
        endpoint="https://detector.example.invalid/api/v1/detect",
        service_key=SecretStr(KEY),
        transport_security="verified_https",
    )
    assert inspect(secure, lambda r: wire(body_for(r))).action is Action.PERMIT
    assert KEY not in repr(secure) + secure.model_dump_json()


@pytest.mark.parametrize("phase", ["create", "open", "close"])
def test_lifecycle_errors_are_sanitized(phase, settings, monkeypatch):
    class Failing(httpx.MockTransport):
        closed = False

        async def __aenter__(self):
            if phase == "open":
                raise RuntimeError(KEY + PRIVATE)
            return self

        async def aclose(self):
            self.closed = True
            if phase == "close":
                raise RuntimeError(KEY + PRIVATE)

    if phase == "create":
        monkeypatch.setattr(httpx, "AsyncClient", Mock(side_effect=RuntimeError(KEY + PRIVATE)))
    transport = Failing(lambda r: wire(body_for(r)))

    async def run():
        client = DetectionClient(settings, transport=transport)
        with pytest.raises(ClientLifecycleError) as caught:
            async with client:
                pass
        assert KEY not in str(caught.value) and PRIVATE not in str(caught.value)
        assert not client.is_open

    asyncio.run(run())
    assert transport.closed is (phase != "create")


def test_tls_bypass_transport_is_not_accepted(settings):
    with pytest.raises(GatewayConfigurationError):
        DetectionClient(settings, transport=httpx.AsyncHTTPTransport(verify=False))
    client = DetectionClient(settings)
    with pytest.raises(AttributeError):
        client.settings = settings.model_copy(update={"endpoint": "http://evil.invalid/detect"})


def test_client_cannot_cross_event_loops(settings):
    client = DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r))))
    asyncio.run(client.__aenter__())
    try:
        verdict = asyncio.run(client.inspect("Notebook"))
        assert verdict.failure is FailureCategory.LIFECYCLE
    finally:
        asyncio.run(client.aclose())
