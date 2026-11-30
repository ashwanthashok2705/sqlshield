import asyncio
import logging
from dataclasses import FrozenInstanceError
from unittest.mock import Mock

import httpx
import pytest

from gateway_tests.conftest import KEY, PRIVATE, body_for, wire
from sqlshield_gateway import (
    Action,
    ContextRejected,
    DetectionClient,
    EnforcementContext,
    ExecutionStatus,
    FailureCategory,
    OperationFailed,
    Protection,
    ProtectionDenied,
    Verdict,
)


@pytest.mark.parametrize(
    "case,status",
    [
        ("ALLOW", "SUCCEEDED"),
        ("MONITOR", "SUCCEEDED"),
        ("BLOCK", "DENIED"),
        ("REVIEW", "DENIED"),
        ("auth", "DENIED"),
        ("malformed", "DENIED"),
        ("degraded", "DENIED"),
        ("timeout", "DENIED"),
        ("unexpected", "DENIED"),
        ("network", "DENIED"),
    ],
)
def test_protected_operation_counts_and_events(case, status, settings, caplog):
    def handler(request):
        if case == "auth":
            return wire({}, status=401)
        if case == "malformed":
            return wire(b"{")
        if case in {"timeout", "unexpected", "network"}:
            raise {"timeout": httpx.ReadTimeout, "unexpected": RuntimeError, "network": httpx.ConnectError}[case](
                PRIVATE
            )
        body = body_for(request, case if case in {"ALLOW", "MONITOR", "BLOCK", "REVIEW"} else "ALLOW")
        if case == "degraded":
            body["degraded_mode"] = True
        return wire(body)

    events = []
    operation = Mock(return_value="safe result")
    request = object()

    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(handler)) as client:
            protection = Protection(client, event_sink=events.append)
            if status == "DENIED":
                with pytest.raises(ProtectionDenied):
                    async with protection.authorize(request, PRIVATE) as context:
                        await context.execute(request, operation)
            else:
                async with protection.authorize(request, PRIVATE) as context:
                    assert await context.execute(request, operation) == "safe result"

    with caplog.at_level(logging.DEBUG):
        asyncio.run(run())
    assert operation.call_count == (1 if status == "SUCCEEDED" else 0)
    assert events[0].execution is ExecutionStatus.NOT_STARTED
    assert events[-1].execution.value == ("SUCCEEDED" if status == "SUCCEEDED" else "NOT_STARTED")
    assert all(0 <= e.latency_ms <= 60000 for e in events)
    assert KEY not in repr(events) + caplog.text and PRIVATE not in repr(events) + caplog.text
    with pytest.raises(FrozenInstanceError):
        events[0].outcome = "PERMIT"


@pytest.mark.parametrize(
    "attempt",
    ["constructed", "uninitialized", "clone", "foreign-request", "used", "expired", "ended", "foreign-task", "nested"],
)
def test_forged_stale_or_reused_contexts_fail(attempt, settings):
    operation = Mock(return_value="ok")
    request = object()
    if attempt == "constructed":
        with pytest.raises(ContextRejected):
            EnforcementContext()
        operation.assert_not_called()
        return

    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            protection = Protection(client)
            async with protection.authorize(request, "inspected") as context:
                if attempt == "uninitialized":
                    context = object.__new__(EnforcementContext)
                elif attempt == "clone":
                    clone = object.__new__(EnforcementContext)
                    object.__setattr__(clone, "_owner", protection)
                    context = clone
                elif attempt == "used":
                    assert await context.execute(request, operation) == "ok"
                    operation.reset_mock()
                elif attempt == "expired":
                    protection._grants[context].created -= settings.authorization_ttl + 1
                if attempt == "ended":
                    pass
                elif attempt == "foreign-task":
                    with pytest.raises(ContextRejected):
                        await asyncio.create_task(context.execute(request, operation))
                elif attempt == "nested":
                    async with protection.authorize(object(), "different input"):
                        with pytest.raises(ContextRejected):
                            await context.execute(request, operation)
                else:
                    with pytest.raises(ContextRejected):
                        await context.execute(object() if attempt == "foreign-request" else request, operation)
            if attempt == "ended":
                with pytest.raises(ContextRejected):
                    await context.execute(request, operation)
            assert not protection._grants

    asyncio.run(run())
    operation.assert_not_called()


def test_concurrent_requests_cannot_exchange_grants(settings):
    executions = []

    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            protection = Protection(client)
            ready = asyncio.Event()
            grants = []

            async def request_task(text):
                request = object()
                async with protection.authorize(request, text) as context:
                    grants.append(context)
                    if len(grants) == 2:
                        ready.set()
                    await ready.wait()
                    foreign = next(c for c in grants if c is not context)
                    with pytest.raises(ContextRejected):
                        await foreign.execute(request, lambda value: executions.append("BAD"))
                    await context.execute(request, lambda value: executions.append(value))

            await asyncio.gather(request_task("one"), request_task("two"))
            assert not protection._grants

    asyncio.run(run())
    assert sorted(executions) == ["one", "two"]


@pytest.mark.parametrize("decision", ["ALLOW", "BLOCK"])
def test_telemetry_failure_never_changes_policy(decision, settings):
    operation = Mock()
    sink = Mock(side_effect=RuntimeError(KEY + PRIVATE))

    async def run():
        async with DetectionClient(
            settings, transport=httpx.MockTransport(lambda r: wire(body_for(r, decision)))
        ) as client:
            guard = Protection(client, event_sink=sink)
            request = object()
            if decision == "BLOCK":
                with pytest.raises(ProtectionDenied):
                    async with guard.authorize(request, PRIVATE) as context:
                        await context.execute(request, operation)
            else:
                async with guard.authorize(request, PRIVATE) as context:
                    await context.execute(request, operation)

    asyncio.run(run())
    assert operation.call_count == (1 if decision == "ALLOW" else 0)
    assert sink.call_count >= 1


def test_unknown_execution_status_no_retry(settings, caplog):
    calls = []
    events = []

    def operation(text):
        calls.append(text)  # An effect may occur before this exception.
        raise RuntimeError(KEY + PRIVATE)

    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            protection = Protection(client, event_sink=events.append)
            request = object()
            async with protection.authorize(request, PRIVATE) as context:
                with pytest.raises(OperationFailed) as caught:
                    await context.execute(request, operation)
                assert PRIVATE not in str(caught.value) and KEY not in str(caught.value)
                with pytest.raises(ContextRejected):
                    await context.execute(request, operation)

    with caplog.at_level(logging.DEBUG):
        asyncio.run(run())
    assert calls == [PRIVATE]
    assert events[-1].execution is ExecutionStatus.UNKNOWN
    assert events[-2].failure is FailureCategory.OPERATION
    assert events[-1].failure is FailureCategory.INVALID_CONTEXT
    assert PRIVATE not in caplog.text and KEY not in caplog.text


def test_async_operation_cancel_is_unknown_and_consumed(settings):
    events = []

    async def operation(text):
        raise asyncio.CancelledError()

    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            protection = Protection(client, event_sink=events.append)
            request = object()
            async with protection.authorize(request, "input") as context:
                with pytest.raises(asyncio.CancelledError):
                    await context.execute(request, operation)
                with pytest.raises(ContextRejected):
                    await context.execute(request, operation)

    asyncio.run(run())
    assert events[-1].execution is ExecutionStatus.UNKNOWN


def test_forged_permit_diagnostic_never_issues_context(settings):
    from unittest.mock import AsyncMock

    fake = Mock(spec=DetectionClient)
    fake.settings = settings
    fake.inspect = AsyncMock(return_value=Verdict(Action.PERMIT, "ALLOW", PRIVATE))
    operation = Mock()

    async def run():
        with pytest.raises(ProtectionDenied):
            async with Protection(fake).authorize(object(), "input") as context:
                await context.execute(object(), operation)

    asyncio.run(run())
    operation.assert_not_called()


def test_slow_telemetry_cannot_extend_grant_lifetime(settings):
    import time

    operation = Mock()

    def sink(event):
        time.sleep(0.03)

    async def run():
        short_lived = settings.model_copy(update={"authorization_ttl": 0.01})
        async with DetectionClient(short_lived, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            protection = Protection(client, event_sink=sink)
            request = object()
            async with protection.authorize(request, "input") as context:
                with pytest.raises(ContextRejected):
                    await context.execute(request, operation)

    asyncio.run(run())
    operation.assert_not_called()


def test_none_request_never_issues_permit(settings):
    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            with pytest.raises(ProtectionDenied) as caught:
                async with Protection(client).authorize(None, "input"):
                    pytest.fail("A request identity is required")
            assert caught.value.verdict.action is Action.DENY

    asyncio.run(run())


def test_forged_context_cannot_delegate_to_an_untrusted_issuer():
    from unittest.mock import AsyncMock

    owner = Mock()
    owner._execute = AsyncMock()
    context = object.__new__(EnforcementContext)
    object.__setattr__(context, "_owner", owner)
    operation = Mock()

    async def run():
        with pytest.raises(ContextRejected):
            await context.execute(object(), operation)

    asyncio.run(run())
    owner._execute.assert_not_called()
    operation.assert_not_called()


def test_executor_queue_cannot_delay_execution_beyond_grant_ttl(settings):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    entered = threading.Event()
    release = threading.Event()
    operation = Mock()
    events = []

    def occupy_worker():
        entered.set()
        release.wait(timeout=2)

    async def run():
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=1))
        occupied = asyncio.create_task(asyncio.to_thread(occupy_worker))
        while not entered.is_set():
            await asyncio.sleep(0.001)

        async def free_worker():
            await asyncio.sleep(0.05)
            release.set()

        short = settings.model_copy(update={"authorization_ttl": 0.01})
        try:
            async with DetectionClient(short, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
                guard = Protection(client, event_sink=events.append)
                request = object()
                async with guard.authorize(request, "input") as context:
                    releasing = asyncio.create_task(free_worker())
                    with pytest.raises(ContextRejected):
                        await context.execute(request, operation)
                    await releasing
        finally:
            release.set()
            await occupied

    asyncio.run(run())
    operation.assert_not_called()
    assert events[-1].execution is ExecutionStatus.NOT_STARTED
    assert events[-1].outcome == "DENY"


def test_callback_exception_cannot_impersonate_pre_execution_rejection(settings):
    from sqlshield_gateway.protection import _NotStarted

    effects = []
    events = []

    def operation(text):
        effects.append(text)
        raise _NotStarted()

    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as client:
            request = object()
            async with Protection(client, event_sink=events.append).authorize(request, "input") as context:
                with pytest.raises(OperationFailed):
                    await context.execute(request, operation)

    asyncio.run(run())
    assert effects == ["input"]
    assert events[-1].execution is ExecutionStatus.UNKNOWN
