"""Explicit operation guard. Contexts are scoped, input-bound and single-use."""

import asyncio
import inspect
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TypeVar
from uuid import UUID, uuid4

from sqlshield_gateway.client import DetectionClient
from sqlshield_gateway.config import GatewayConfigurationError
from sqlshield_gateway.events import EnforcementEvent, EventSink, ExecutionStatus, FailureCategory
from sqlshield_gateway.policy import Action, Verdict, permits
from sqlshield_gateway.schemas import DecisionEnum

logger = logging.getLogger("sqlshield.gateway")
T = TypeVar("T")


class GatewayError(RuntimeError):
    """Only bounded, safe public diagnostics are exposed."""


class ProtectionDenied(GatewayError):
    def __init__(self, verdict: Verdict) -> None:
        super().__init__("SQLShield denied the protected operation.")
        self.verdict = verdict


class ContextRejected(GatewayError):
    def __init__(self) -> None:
        super().__init__("SQLShield authorization context is invalid or no longer usable.")


class OperationFailed(GatewayError):
    def __init__(self) -> None:
        super().__init__("Protected operation failed; execution status is unknown. Do not automatically retry.")


class _NotStarted(Exception):
    """A queued synchronous callback expired/revoked before worker entry."""


@dataclass
class _Grant:
    request: object
    task: asyncio.Task
    token: object
    text: str
    verdict: Verdict
    created: float
    consumed: bool = False
    revoked: bool = False


class EnforcementContext:
    """Not constructible by callers; only execute() can consume an active grant."""

    __slots__ = ("_owner",)

    def __init__(self) -> None:
        raise ContextRejected()

    def __setattr__(self, name: str, value: object) -> None:
        raise ContextRejected()

    @property
    def verdict(self) -> Verdict:
        return self._owner._describe(self)

    @property
    def correlation_id(self) -> str:
        return self.verdict.correlation_id

    async def execute(self, request: object, operation: Callable[[str], T | Awaitable[T]]) -> T:
        """Pass the exact inspected string to one synchronous or async operation."""
        try:
            owner = self._owner
        except AttributeError:
            raise ContextRejected() from None
        if type(self) is not EnforcementContext or type(owner) is not Protection:
            raise ContextRejected()
        return await owner._execute(self, request, operation)


class Protection:
    """Trusted server configuration and DI; not a sandbox against Python code."""

    def __init__(
        self,
        client: DetectionClient,
        *,
        event_sink: EventSink | None = None,
        required_audit: Callable[[EnforcementEvent], Awaitable[bool]] | None = None,
    ):
        if event_sink is not None and (not callable(event_sink) or inspect.iscoroutinefunction(event_sink)):
            raise GatewayConfigurationError("The event sink must be a synchronous callable.")
        self.client = client
        self._sink = event_sink
        if required_audit is not None and not (
            inspect.iscoroutinefunction(required_audit)
            or (callable(required_audit) and inspect.iscoroutinefunction(required_audit.__call__))
        ):
            raise GatewayConfigurationError("Required audit must be an async acknowledgement callable.")
        self._required_audit = required_audit
        self._active: ContextVar[object | None] = ContextVar("sqlshield_operation_scope", default=None)
        self._grants: dict[EnforcementContext, _Grant] = {}
        self._admitted = 0

    def _emit(
        self,
        verdict: Verdict,
        execution: ExecutionStatus,
        start: float,
        failure: FailureCategory | None = None,
        *,
        phase: str = "decision",
        gateway_overhead_ms: int | None = None,
    ) -> None:
        from datetime import UTC, datetime

        try:
            if not self.client.settings.emit_events:
                return
            event = EnforcementEvent(
                verdict.correlation_id,
                datetime.now(UTC),
                verdict.decision,
                verdict.action.value,
                "healthy"
                if verdict.reason == "validated_decision"
                else ("degraded" if verdict.failure is FailureCategory.DEGRADED else "failed"),
                failure or verdict.failure,
                execution,
                min(60000, max(0, int((time.monotonic() - start) * 1000))),
                phase=phase,
                gateway_overhead_ms=gateway_overhead_ms,
            )
            if self._sink is None:
                logger.info("SQLShield enforcement event: %s", event.as_dict())
            else:
                self._sink(event)
        except Exception:
            # Optional monitoring cannot authorize, alter or retry an operation.
            pass

    @staticmethod
    def _normalize(verdict: object) -> Verdict:
        reasons = {
            "validated_decision",
            "detector_degraded",
            "invalid_detector_response",
            "invalid_input",
            "client_not_open",
            "detector_http_failure",
            "truncated_detector_response",
            "detector_transport_failure",
            "unexpected_detector_failure",
        }
        try:
            valid = (
                type(verdict) is Verdict
                and type(verdict.action) is Action
                and (verdict.decision is None or type(verdict.decision) is DecisionEnum)
                and type(verdict.failure) is FailureCategory
                and type(verdict.reason) is str
                and verdict.reason in reasons
                and type(verdict.correlation_id) is str
                and len(verdict.correlation_id) == 36
                and str(UUID(verdict.correlation_id)) == verdict.correlation_id
            )
        except (ValueError, TypeError, AttributeError):
            valid = False
        if not valid or (verdict.action is Action.PERMIT and not permits(verdict)):
            return Verdict(
                Action.DENY, None, "invalid_detector_response", str(uuid4()), FailureCategory.INVALID_RESPONSE
            )
        return verdict

    @asynccontextmanager
    async def authorize(self, request: object, text: str) -> AsyncIterator[EnforcementContext]:
        # Includes detector wait, required audit, grant lifetime and execution.
        # Fail immediately rather than accumulate suspended requests/grants.
        if self._admitted >= getattr(self.client.settings, "max_protected_requests", 128):
            verdict = Verdict(
                Action.UNAVAILABLE, None, "detector_transport_failure", str(uuid4()), FailureCategory.CAPACITY
            )
            self._emit(verdict, ExecutionStatus.NOT_STARTED, time.monotonic())
            raise ProtectionDenied(verdict)
        self._admitted += 1
        try:
            async with self._authorize(request, text) as context:
                yield context
        finally:
            self._admitted -= 1

    @asynccontextmanager
    async def _authorize(self, request: object, text: str) -> AsyncIterator[EnforcementContext]:
        """No caller-supplied decision/context is accepted as authorization."""
        started = time.monotonic()
        try:
            verdict = self._normalize(await self.client.inspect(text))
        except Exception:
            verdict = Verdict(
                Action.UNAVAILABLE, None, "unexpected_detector_failure", str(uuid4()), FailureCategory.UNEXPECTED
            )
        detector_elapsed = time.monotonic() - started
        if request is None:
            verdict = Verdict(
                Action.DENY, None, "invalid_detector_response", str(uuid4()), FailureCategory.INVALID_CONTEXT
            )
        # Mandatory mode guarantees acknowledged durable permission intent BEFORE
        # issuing any grant. A callback exception/cancellation cannot authorize SQL.
        audit_event = None
        if permits(verdict) and self._required_audit is not None:
            from datetime import UTC, datetime

            audit_event = EnforcementEvent(
                verdict.correlation_id,
                datetime.now(UTC),
                verdict.decision,
                verdict.action.value,
                "healthy",
                verdict.failure,
                ExecutionStatus.NOT_STARTED,
                min(60000, max(0, int((time.monotonic() - started) * 1000))),
                phase="audit_intent",
            )
            try:
                async with asyncio.timeout(5):
                    if await self._required_audit(audit_event) is not True:
                        raise ValueError("Audit not acknowledged")
            except Exception:
                verdict = Verdict(
                    Action.DENY, verdict.decision, "validated_decision", verdict.correlation_id, FailureCategory.AUDIT
                )
                self._emit(verdict, ExecutionStatus.NOT_STARTED, started, phase="audit")
                audit_event = None
        issued_at = time.monotonic()
        self._emit(
            verdict,
            ExecutionStatus.NOT_STARTED,
            started,
            gateway_overhead_ms=min(60000, max(0, int((issued_at - started - detector_elapsed) * 1000))),
        )
        if not permits(verdict):
            raise ProtectionDenied(verdict)
        ctx = object.__new__(EnforcementContext)
        object.__setattr__(ctx, "_owner", self)
        token = object()
        scope = self._active.set(token)
        self._grants[ctx] = _Grant(request, asyncio.current_task(), token, text, verdict, issued_at)
        try:
            yield ctx
        finally:
            grant = self._grants.get(ctx)
            if grant is not None:
                grant.revoked = True
            self._grants.pop(ctx, None)
            self._active.reset(scope)

    def reject_input(self) -> ProtectionDenied:
        """Issue only a safe denial/event for malformed integration input."""
        verdict = Verdict(Action.DENY, None, "invalid_input", str(uuid4()), FailureCategory.INVALID_INPUT)
        self._emit(verdict, ExecutionStatus.NOT_STARTED, time.monotonic())
        return ProtectionDenied(verdict)

    def _describe(self, ctx: EnforcementContext) -> Verdict:
        grant = self._grants.get(ctx)
        if grant is None:
            raise ContextRejected()
        return grant.verdict

    async def _execute(
        self, ctx: EnforcementContext, request: object, operation: Callable[[str], T | Awaitable[T]]
    ) -> T:
        grant = self._grants.get(ctx)
        if (
            grant is None
            or grant.consumed
            or request is not grant.request
            or asyncio.current_task() is not grant.task
            or self._active.get() is not grant.token
            or time.monotonic() - grant.created > self.client.settings.authorization_ttl
            or not permits(grant.verdict)
            or not callable(operation)
        ):
            rejected = Verdict(
                Action.DENY, None, "invalid_detector_response", str(uuid4()), FailureCategory.INVALID_CONTEXT
            )
            self._emit(rejected, ExecutionStatus.UNKNOWN, time.monotonic(), phase="context")
            raise ContextRejected()
        # Consume before any await/callback; racing/cancelled requests cannot reuse it.
        grant.consumed = True
        operation_started = time.monotonic()
        callback_entered = False

        def invoke_sync():
            nonlocal callback_entered
            # The executor queue may outlive the request or authorization TTL.
            if grant.revoked or time.monotonic() - grant.created > self.client.settings.authorization_ttl:
                raise _NotStarted()
            callback_entered = True
            return operation(grant.text)

        try:
            if inspect.iscoroutinefunction(operation):
                callback_entered = True
                result = await operation(grant.text)
            else:
                result = await asyncio.to_thread(invoke_sync)
                if inspect.isawaitable(result):
                    result = await result
        except _NotStarted:
            if callback_entered:
                self._emit(
                    grant.verdict,
                    ExecutionStatus.UNKNOWN,
                    operation_started,
                    FailureCategory.OPERATION,
                    phase="operation",
                )
                raise OperationFailed() from None
            denied = Verdict(
                Action.DENY,
                grant.verdict.decision,
                "validated_decision",
                grant.verdict.correlation_id,
                FailureCategory.INVALID_CONTEXT,
            )
            self._emit(denied, ExecutionStatus.NOT_STARTED, operation_started, phase="operation")
            raise ContextRejected() from None
        except asyncio.CancelledError:
            self._emit(
                grant.verdict, ExecutionStatus.UNKNOWN, operation_started, FailureCategory.OPERATION, phase="operation"
            )
            raise
        except Exception:
            self._emit(
                grant.verdict, ExecutionStatus.UNKNOWN, operation_started, FailureCategory.OPERATION, phase="operation"
            )
            raise OperationFailed() from None
        self._emit(grant.verdict, ExecutionStatus.SUCCEEDED, operation_started, phase="operation")
        return result

    @asynccontextmanager
    async def lifespan(self, app: object) -> AsyncIterator[None]:
        """Pass as FastAPI(lifespan=protection.lifespan), or compose explicitly."""
        try:
            async with self.client:
                yield
        finally:
            for grant in self._grants.values():
                grant.revoked = True
            self._grants.clear()
