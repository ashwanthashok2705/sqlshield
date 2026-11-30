"""Pooled, authenticated detection client. Explicit async lifetime, no retries."""

import asyncio
import json
import logging
from dataclasses import replace
from typing import Self
from uuid import uuid4

import httpx

from sqlshield_gateway.config import GatewayConfigurationError, GatewaySettings, validated_settings
from sqlshield_gateway.events import FailureCategory
from sqlshield_gateway.policy import Action, Verdict, validate_verdict


class TransportLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = "Detector HTTP transport event"
        record.args = ()
        record.exc_info = record.exc_text = record.stack_info = None
        record.__dict__.pop("message", None)
        return True


class ClientLifecycleError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("SQLShield client lifecycle failed; no verified detector result is available.")


def _protect_transport_logs() -> None:
    names = {
        "httpx",
        "httpcore.connection",
        "httpcore.http11",
        "httpcore.http2",
        "httpcore.proxy",
        "httpcore.socks",
    }
    names.update(name for name in logging.Logger.manager.loggerDict if name.startswith(("httpx.", "httpcore.")))
    for name in names:
        logger = logging.getLogger(name)
        if not any(isinstance(f, TransportLogFilter) for f in logger.filters):
            logger.addFilter(TransportLogFilter())


class DetectionClient:
    """One client per application/event loop; open via async with or lifespan.

    A custom transport is a trusted server-side test/embedding seam, never a
    request parameter. Default transport always verifies TLS and ignores proxies.
    """

    def __init__(self, settings: GatewaySettings, *, transport: httpx.AsyncBaseTransport | None = None):
        self._settings = validated_settings(settings)
        if isinstance(transport, httpx.AsyncHTTPTransport):
            raise GatewayConfigurationError(
                "Custom network transports are unsupported; use the verified built-in transport."
            )
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._closed = False
        self._ready = False
        self._inflight = 0
        _protect_transport_logs()

    @property
    def settings(self) -> GatewaySettings:
        return self._settings

    @property
    def is_open(self) -> bool:
        return self._ready and not self._closed and self._client is not None and not self._client.is_closed

    async def __aenter__(self) -> Self:
        if self._closed or self._client is not None:
            raise ClientLifecycleError()
        self._loop = asyncio.get_running_loop()
        self._client = self._create_http_client()
        try:
            await self._client.__aenter__()
            self._ready = not self._closed
        except BaseException as error:
            try:
                await self.aclose()
            except Exception:
                pass
            if not isinstance(error, Exception):
                raise
            raise ClientLifecycleError() from None
        return self

    def _create_http_client(self) -> httpx.AsyncClient:
        try:
            return httpx.AsyncClient(
                transport=self._transport,
                verify=True,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(
                    self.settings.response_timeout,
                    connect=self.settings.connect_timeout,
                    pool=self.settings.connect_timeout,
                    write=self.settings.connect_timeout,
                ),
                limits=httpx.Limits(
                    max_connections=self.settings.max_connections,
                    max_keepalive_connections=self.settings.max_keepalive_connections,
                ),
            )
        except Exception:
            self._closed = True
            raise ClientLifecycleError() from None

    async def aclose(self) -> None:
        self._closed = True
        self._ready = False
        if self._client is not None:
            try:
                async with asyncio.timeout(self.settings.shutdown_timeout):
                    await self._client.aclose()
            except Exception:
                raise ClientLifecycleError() from None

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def inspect(self, text: str) -> Verdict:
        if self._inflight >= self.settings.max_inflight:
            return Verdict(
                Action.UNAVAILABLE, None, "detector_transport_failure", str(uuid4()), FailureCategory.CAPACITY
            )
        self._inflight += 1
        try:
            result = await self._inspect(text)
            if self._closed:
                return Verdict(
                    Action.UNAVAILABLE, None, "client_not_open", result.correlation_id, FailureCategory.LIFECYCLE
                )
            return result
        finally:
            self._inflight -= 1

    async def _inspect(self, text: str) -> Verdict:
        correlation = str(uuid4())

        def deny(action: Action, reason: str, failure: FailureCategory) -> Verdict:
            return Verdict(action, None, reason, correlation, failure)

        try:
            # Do not encode or serialize an unbounded value first.
            if type(text) is not str or not 1 <= len(text) <= self.settings.max_input_chars or not text.strip():
                return deny(Action.DENY, "invalid_input", FailureCategory.INVALID_INPUT)
            if len(text.encode("utf-8")) > self.settings.max_input_bytes:
                return deny(Action.DENY, "invalid_input", FailureCategory.INVALID_INPUT)
            body = json.dumps(
                {"query": text, "request_id": correlation, "dbms": "ANY"}, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            if len(body) > self.settings.max_request_bytes:
                return deny(Action.DENY, "invalid_input", FailureCategory.INVALID_INPUT)
            if not self.is_open or self._loop is not asyncio.get_running_loop():
                return deny(Action.UNAVAILABLE, "client_not_open", FailureCategory.LIFECYCLE)
            async with asyncio.timeout(self.settings.response_timeout):
                async with self._client.stream(
                    "POST",
                    self.settings.endpoint,
                    content=body,
                    headers={
                        "X-SQLShield-Service-Key": self.settings.service_key.get_secret_value(),
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                    },
                ) as response:
                    if response.status_code != 200:
                        action = Action.UNAVAILABLE if response.status_code >= 500 else Action.DENY
                        failure = (
                            FailureCategory.AUTHENTICATION
                            if response.status_code in {401, 403}
                            else FailureCategory.HTTP_ERROR
                        )
                        return deny(action, "detector_http_failure", failure)
                    if (
                        len(response.headers.get_list("content-type")) != 1
                        or response.headers["content-type"].split(";", 1)[0].strip().lower() != "application/json"
                        or len(response.headers.get_list("content-encoding")) > 1
                        or response.headers.get("content-encoding", "identity").lower() != "identity"
                    ):
                        return deny(Action.DENY, "invalid_detector_response", FailureCategory.INVALID_RESPONSE)
                    received = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(received) + len(chunk) > self.settings.max_response_bytes:
                            return deny(Action.DENY, "invalid_detector_response", FailureCategory.INVALID_RESPONSE)
                        received.extend(chunk)
                    length = response.headers.get("content-length")
                    if len(response.headers.get_list("content-length")) > 1 or (
                        length is not None
                        and (
                            len(length) > 10
                            or not length.isascii()
                            or not length.isdecimal()
                            or int(length) != len(received)
                        )
                    ):
                        return deny(Action.UNAVAILABLE, "truncated_detector_response", FailureCategory.INVALID_RESPONSE)
                    return replace(validate_verdict(bytes(received), correlation, text), correlation_id=correlation)
        except UnicodeError:
            return deny(Action.DENY, "invalid_input", FailureCategory.INVALID_INPUT)
        except (httpx.TimeoutException, TimeoutError):
            return deny(Action.UNAVAILABLE, "detector_transport_failure", FailureCategory.TIMEOUT)
        except (httpx.HTTPError, OSError):
            return deny(Action.UNAVAILABLE, "detector_transport_failure", FailureCategory.TRANSPORT)
        except Exception:
            # Do not let unexpected transport/decoder exceptions reach SQL or logs.
            return deny(Action.UNAVAILABLE, "unexpected_detector_failure", FailureCategory.UNEXPECTED)
