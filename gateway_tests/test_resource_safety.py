"""Deterministic bounded admission, cancellation and cleanup; no live sockets."""

import asyncio

import httpx
import pytest

from gateway_tests.conftest import body_for, wire
from sqlshield_gateway import DetectionClient, Protection, ProtectionDenied
from sqlshield_gateway.events import FailureCategory


def test_gateway_admission_cancellation_and_client_reuse(settings):
    async def run():
        entered, release = asyncio.Event(), asyncio.Event()
        calls = []

        async def handler(request):
            calls.append(request)
            entered.set()
            await release.wait()
            return wire(body_for(request))

        config = settings.model_copy(update={"max_inflight": 1})
        async with DetectionClient(config, transport=httpx.MockTransport(handler)) as client:
            pool = client._client
            task = asyncio.create_task(client.inspect("first"))
            await entered.wait()
            assert (await client.inspect("overflow")).failure is FailureCategory.CAPACITY
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert client._inflight == 0
            release.set()
            assert (await client.inspect("next")).action.value == "PERMIT"
            assert client._client is pool and len(calls) == 2
        assert pool.is_closed and client._inflight == 0

    asyncio.run(run())


def test_shutdown_inflight_never_authorizes(settings):
    async def run():
        entered, release = asyncio.Event(), asyncio.Event()

        async def handler(request):
            entered.set()
            await release.wait()
            return wire(body_for(request))

        client = await DetectionClient(settings, transport=httpx.MockTransport(handler)).__aenter__()
        guard = Protection(client)

        async def request():
            with pytest.raises(ProtectionDenied):
                async with guard.authorize(object(), "fixture"):
                    pytest.fail("SQL must not execute after shutdown")

        task = asyncio.create_task(request())
        await entered.wait()
        await client.aclose()
        release.set()
        await task
        assert not guard._grants and client._inflight == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "exception", [httpx.PoolTimeout, httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError]
)
def test_pool_and_transport_faults_never_execute(settings, exception):
    async def run():
        calls = []

        def handler(request):
            calls.append(1)
            raise exception("SYNTHETIC_PRIVATE")

        async with DetectionClient(settings, transport=httpx.MockTransport(handler)) as client:
            guard = Protection(client)
            with pytest.raises(ProtectionDenied):
                async with guard.authorize(object(), "fixture"):
                    pytest.fail("Forbidden execution")
            assert client._inflight == 0 and len(calls) == 1 and not guard._grants

    asyncio.run(run())


def test_cleanup_failure_is_safe_and_client_remains_closed(settings):
    from sqlshield_gateway import ClientLifecycleError

    class Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            return wire(body_for(request))

        async def aclose(self):
            raise RuntimeError("SYNTHETIC_PRIVATE")

    async def run():
        client = await DetectionClient(settings, transport=Transport()).__aenter__()
        with pytest.raises(ClientLifecycleError) as error:
            await client.aclose()
        assert "SYNTHETIC_PRIVATE" not in str(error.value)
        assert not client.is_open and (await client.inspect("fixture")).action.value != "PERMIT"

    asyncio.run(run())


def test_active_grant_capacity_rejects_without_second_detection(settings):
    async def run():
        calls = []

        def handler(request):
            calls.append(1)
            return wire(body_for(request))

        async with DetectionClient(
            settings.model_copy(update={"max_protected_requests": 1}), transport=httpx.MockTransport(handler)
        ) as client:
            guard = Protection(client)
            async with guard.authorize(object(), "first"):
                with pytest.raises(ProtectionDenied) as error:
                    async with guard.authorize(object(), "second"):
                        pytest.fail("capacity bypass")
                assert error.value.verdict.failure is FailureCategory.CAPACITY
                assert len(calls) == len(guard._grants) == guard._admitted == 1
            assert not guard._grants and guard._admitted == 0

    asyncio.run(run())
