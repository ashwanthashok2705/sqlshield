"""Optional FastAPI dependencies at explicit application-operation boundaries."""

import asyncio
import json
import re
from collections.abc import AsyncIterator, Callable

from fastapi import HTTPException, Request

from sqlshield_gateway.config import GatewayConfigurationError
from sqlshield_gateway.policy import Action, finite_number, reject_constant, unique_object
from sqlshield_gateway.protection import (
    ContextRejected,
    EnforcementContext,
    OperationFailed,
    Protection,
    ProtectionDenied,
)


def denial_response(error: ProtectionDenied) -> HTTPException:
    verdict = error.verdict
    return HTTPException(
        status_code={Action.DENY: 403, Action.HOLD: 409, Action.UNAVAILABLE: 503}.get(verdict.action, 403),
        detail={
            "error": "Protected operation denied",
            "correlation_id": verdict.correlation_id,
            "outcome": verdict.action.value,
            "decision": verdict.decision.value if verdict.decision else None,
            "executed": False,
        },
    )


def protect_json(
    protection: Protection, *, field: str, max_body_bytes: int = 65536, body_timeout: float = 3.0
) -> Callable[..., AsyncIterator[EnforcementContext]]:
    """Extract exactly one top-level string field, then yield an operation grant.

    Use on routes without separate Body parameters: FastAPI may parse those before
    dependencies. This reader bounds this dependency's input, not the whole server.
    Keep normal application authentication as separate dependencies.
    """
    if (
        type(field) is not str
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", field) is None
        or type(max_body_bytes) is not int
        or not 1 <= max_body_bytes <= 65536
        or type(body_timeout) not in (int, float)
        or not 0 < body_timeout <= 30
    ):
        raise GatewayConfigurationError("Invalid protection dependency configuration.")

    async def dependency(request: Request) -> AsyncIterator[EnforcementContext]:
        try:
            if (
                len(request.headers.getlist("content-type")) != 1
                or request.headers["content-type"].split(";", 1)[0].strip().lower() != "application/json"
                or request.headers.get("content-encoding", "identity").lower() != "identity"
                or len(request.headers.getlist("content-encoding")) > 1
            ):
                raise ValueError()
            body = bytearray()
            async with asyncio.timeout(body_timeout):
                async for chunk in request.stream():
                    if len(body) + len(chunk) > max_body_bytes:
                        raise ValueError()
                    body.extend(chunk)
            # Reject invalid encoding, duplicate keys and non-object bodies.
            data = json.loads(
                bytes(body).decode("utf-8", errors="strict"),
                object_pairs_hook=unique_object,
                parse_float=finite_number,
                parse_constant=reject_constant,
            )
            if type(data) is not dict or type(data.get(field)) is not str:
                raise ValueError()
            text = data[field]
        except Exception:
            denied = protection.reject_input()
            raise HTTPException(
                422,
                detail={
                    "error": "Invalid protected input",
                    "executed": False,
                    "correlation_id": denied.verdict.correlation_id,
                    "outcome": "DENY",
                },
            ) from None
        try:
            async with protection.authorize(request, text) as context:
                yield context
        except ProtectionDenied as error:
            raise denial_response(error) from None
        except (ContextRejected, OperationFailed):
            # A previous invocation or a partially completed callback may have run.
            raise HTTPException(503, detail={"error": "No verified operation result", "executed": None}) from None

    return dependency
