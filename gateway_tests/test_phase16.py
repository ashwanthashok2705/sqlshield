"""Supplement existing wire/replay matrices with reentrancy and adversarial values."""

import asyncio
from unittest.mock import Mock

import httpx
import pytest

from gateway_tests.conftest import body_for, wire
from sqlshield_gateway import ContextRejected, DetectionClient, Protection, ProtectionDenied


@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", "forged"),
        ("decision", "allow"),
        ("hybrid_risk_score", True),
        ("ml_result", None),
        ("input_length", "7"),
    ],
)
def test_forged_response_never_executes(settings, field, value):
    async def run():
        operation = Mock()

        def response(request):
            body = body_for(request)
            body[field] = value
            return wire(body)

        async with DetectionClient(settings, transport=httpx.MockTransport(response)) as client:
            guard = Protection(client)
            request = object()
            with pytest.raises(ProtectionDenied):
                async with guard.authorize(request, "fixture") as context:
                    await context.execute(request, operation)
        operation.assert_not_called()

    asyncio.run(run())


def test_reentrant_consumption_rejected(settings):
    async def run():
        calls = []
        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            guard = Protection(client)
            request = object()
            async with guard.authorize(request, "fixture") as context:

                async def operation(text):
                    calls.append(text)
                    with pytest.raises(ContextRejected):
                        await context.execute(request, lambda _: calls.append("BAD"))

                await context.execute(request, operation)
            assert calls == ["fixture"] and not guard._grants

    asyncio.run(run())


@pytest.mark.parametrize(
    "payload",
    ["' OR 1=1 --", "'; DROP TABLE products;--", "%27%20UNION%20SELECT", "咖啡\u200b", "((a))\t--", "x" * 8192],
)
def test_parameterized_demo_catalog_remains_intact(payload):
    from demo.protected_app.catalog import Catalog

    catalog = Catalog(":memory:")
    assert catalog.search(payload) == []
    assert catalog.search("Notebook")[0]["name"] == "Notebook"
