"""Thin Phase 11 compatibility adapter; all security policy lives in the SDK."""

from urllib.parse import urlsplit

import httpx

from demo.protected_app.config import DemoSettings
from sqlshield_gateway.client import DetectionClient
from sqlshield_gateway.client import TransportLogFilter as TransportLogFilter
from sqlshield_gateway.config import GatewaySettings
from sqlshield_gateway.policy import Action as Action
from sqlshield_gateway.policy import Verdict as Verdict
from sqlshield_gateway.policy import validate_verdict as validate_verdict


class Gateway(DetectionClient):
    def __init__(self, settings: DemoSettings, *, transport: httpx.AsyncBaseTransport | None = None):
        super().__init__(
            GatewaySettings(
                endpoint=settings.api_url.rstrip("/") + "/detect",
                service_key=settings.service_key,
                transport_security="verified_https"
                if urlsplit(settings.api_url).scheme == "https"
                else "loopback_http",
                connect_timeout=settings.connect_timeout,
                response_timeout=settings.total_timeout,
                max_input_chars=256,
                max_response_bytes=settings.max_response_bytes,
            ),
            transport=transport,
        )

    async def inspect(self, text: str) -> Verdict:
        if self.is_open or self._closed:
            return await super().inspect(text)
        # Legacy in-process consumers without lifespan use a separately owned,
        # one-shot client. Real demo lifespan opens this instance for pooling.
        async with DetectionClient(self.settings, transport=self._transport) as client:
            return await client.inspect(text)
