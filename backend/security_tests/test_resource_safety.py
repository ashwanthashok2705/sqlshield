"""Phase 15: bounded inference retains reservations after HTTP cancellation."""

import asyncio
import threading

import pytest
from fastapi import HTTPException


@pytest.mark.parametrize("cancel", [True, False])
def test_underlying_work_retains_capacity_after_caller_leaves(security_modules, cancel):
    from backend.app.core.workload import Workload

    async def run():
        gate = Workload(1, 5.0 if cancel else 0.1)
        entered, release = threading.Event(), threading.Event()

        def work():
            entered.set()
            release.wait(2)

        task = asyncio.create_task(gate.run(work))
        try:
            await asyncio.to_thread(entered.wait, 1)
            assert entered.is_set()
            if cancel:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(HTTPException) as error:
                    await task
                assert error.value.status_code == 503
            assert len(gate.tasks) == 1
            with pytest.raises(HTTPException):
                await gate.run(lambda: None)
            assert not await gate.close(timeout=0.001)
        finally:
            release.set()
            assert await gate.close(timeout=1)
        await asyncio.sleep(0)
        assert not gate.tasks

    asyncio.run(run())


def test_rate_limit_identity_capacity_and_expiration(security_modules):
    from starlette.requests import Request
    from starlette.responses import Response

    from backend.app.core.middleware import RateLimitMiddleware

    async def run():
        limiter = RateLimitMiddleware(None, max_clients=2, requests_per_minute=1)

        async def next_response(_):
            return Response(status_code=200)

        def req(ip):
            return Request(
                {"type": "http", "path": "/api/v1/detect", "client": (ip, 1), "headers": [], "method": "POST"}
            )

        assert (await limiter.dispatch(req("a"), next_response)).status_code == 200
        assert (await limiter.dispatch(req("b"), next_response)).status_code == 200
        assert (await limiter.dispatch(req("c"), next_response)).status_code == 503
        assert (await limiter.dispatch(req("a"), next_response)).status_code == 429
        assert len(limiter._request_history) == 2
        for timestamps in limiter._request_history.values():
            timestamps[0] = -1000
        assert (await limiter.dispatch(req("c"), next_response)).status_code == 200
        assert len(limiter._request_history) == 1

    asyncio.run(run())


def test_route_capacity_response_preserved(
    security_modules, detection_results, client_factory, authenticate, monkeypatch
):
    from backend.app.core.workload import Workload

    gate = Workload(1)
    gate.closed = True
    monkeypatch.setattr(security_modules.detect, "analysis_workload", gate)
    with client_factory(security_modules.detect.router) as client:
        result = client.post("/api/v1/detect", headers=authenticate("analyst"), json={"query": "fixture"})
    assert result.status_code == 503 and "capacity" in result.text


def test_workload_exception_cleanup_and_loop_progress(security_modules):
    from backend.app.core.workload import Workload

    async def run():
        gate = Workload(1)

        def broken():
            raise RuntimeError("synthetic")

        with pytest.raises(RuntimeError):
            await gate.run(broken)
        await asyncio.sleep(0)
        assert not gate.tasks
        assert await gate.run(lambda: 42) == 42
        assert await gate.close()
        with pytest.raises(HTTPException):
            await gate.run(lambda: 0)

    asyncio.run(run())
