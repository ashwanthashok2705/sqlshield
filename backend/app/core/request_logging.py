"""Bounded, allow-listed request diagnostics without input/exception serialization."""

import hashlib
import logging
import re
import uuid
from typing import Any

from fastapi import Request
from fastapi.routing import APIRoute

MAX_REQUEST_ID_LENGTH = 64
MAX_LOG_ERRORS = 20
MAX_LOCATION_DEPTH = 6
MAX_LOCATION_LENGTH = 128
MAX_ROUTE_LENGTH = 160

_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}", re.ASCII)
_ROUTE = re.compile(r"[A-Za-z0-9_/{}/.:-]+", re.ASCII)
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"})

# Values are server-owned strings. Never reflect an arbitrary location, message,
# error type or ctx, even if it resembles a harmless identifier.
_FIELDS = {
    name: name
    for name in (
        "body",
        "query",
        "path",
        "header",
        "cookie",
        "username",
        "password",
        "refresh_token",
        "email",
        "full_name",
        "role",
        "is_active",
        "dbms",
        "dbms_context",
        "metadata",
        "request_id",
        "queries",
        "batch_id",
        "top_k",
        "user_id",
        "detection_id",
        "page",
        "size",
        "decision",
        "action",
    )
}
_ERROR_MESSAGES = {
    "missing": "Field required",
    "string_type": "Input should be a valid string",
    "string_too_short": "String is too short",
    "string_too_long": "String is too long",
    "string_unicode": "Input should be a valid string",
    "int_type": "Input should be a valid integer",
    "int_parsing": "Input should be a valid integer",
    "int_from_float": "Input should be a valid integer",
    "float_type": "Input should be a valid number",
    "float_parsing": "Input should be a valid number",
    "finite_number": "Input should be a finite number",
    "bool_type": "Input should be a valid boolean",
    "bool_parsing": "Input should be a valid boolean",
    "dict_type": "Input should be a valid dictionary",
    "list_type": "Input should be a valid list",
    "model_type": "Input should be a valid object",
    "model_attributes_type": "Input should be a valid object",
    "too_short": "Input contains too few items",
    "too_long": "Input contains too many items",
    "greater_than": "Input must exceed the minimum allowed value",
    "greater_than_equal": "Input is below the minimum allowed value",
    "less_than": "Input must be below the maximum allowed value",
    "less_than_equal": "Input exceeds the maximum allowed value",
    "enum": "Input should be a valid enum value",
    "literal_error": "Input is not an allowed value",
    "uuid_type": "Input should be a valid UUID",
    "uuid_parsing": "Input should be a valid UUID",
    "uuid_version": "Input should be a valid UUID version",
    "json_invalid": "Invalid JSON",
    "json_type": "Input should be valid JSON",
    "extra_forbidden": "Extra inputs are not permitted",
    "value_error": "Invalid input value",
}


def safe_request_id(value: Any) -> str:
    """Preserve bounded ASCII correlation IDs; replace invalid IDs rather than trim."""
    if type(value) is str and len(value) <= MAX_REQUEST_ID_LENGTH and _REQUEST_ID.fullmatch(value):
        return value
    return str(uuid.uuid4())


def safe_error_detail(error: Any) -> dict[str, str]:
    """Project only approved schema locations/types and static client messages."""
    if type(error) is not dict:
        error = {}
    code = error.get("type")
    if type(code) is not str or len(code) > 64 or code not in _ERROR_MESSAGES:
        code = "value_error"
    location = error.get("loc", ())
    parts = []
    if type(location) in (tuple, list):
        for part in location[:MAX_LOCATION_DEPTH]:
            if type(part) is str and len(part) <= 64 and part in _FIELDS:
                parts.append(_FIELDS[part])
            elif type(part) is int:
                parts.append("[index]")
            else:
                parts.append("[field]")
        if len(location) > MAX_LOCATION_DEPTH:
            parts.append("[...]")
    field = " -> ".join(parts)[:MAX_LOCATION_LENGTH] or "request"
    return {"field": field, "message": _ERROR_MESSAGES[code], "type": code}


def request_diagnostics(request: Request, request_id: str, *, validation: bool) -> dict[str, Any]:
    """Never use raw paths, URLs, headers, exception names/messages or request IDs."""
    route = request.scope.get("route")
    template = route.path if isinstance(route, APIRoute) else None
    if type(template) is not str or len(template) > MAX_ROUTE_LENGTH or not _ROUTE.fullmatch(template):
        template = "<unmatched>"
    method = request.method if request.method in _METHODS else "OTHER"
    return {
        "event": "request_validation_failed" if validation else "request_failed",
        "event_id": str(uuid.uuid4()),
        # Valid client IDs are still echoed for compatibility. Hash them in logs
        # so even an accidentally supplied credential is not logged verbatim.
        "request_id_hash": hashlib.sha256(safe_request_id(request_id).encode("ascii")).hexdigest(),
        "method": method,
        "route": template,
    }


def validation_diagnostics(request: Request, request_id: str, details: list[dict[str, str]]) -> dict[str, Any]:
    diagnostic = request_diagnostics(request, request_id, validation=True)
    diagnostic.update(
        {
            "error_count": len(details),
            "errors_truncated": len(details) > MAX_LOG_ERRORS,
            "errors": [{"field": item["field"], "type": item["type"]} for item in details[:MAX_LOG_ERRORS]],
        }
    )
    return diagnostic


_OPERATIONS = {
    "detect_single": "inference_failure",
    "detect_batch": "inference_failure",
    "persist_single": "database_failure",
    "persist_batch": "database_failure",
    "explain": "inference_failure",
    "database_connectivity": "database_failure",
    "initialize_hybrid": "initialization_failure",
    "initialize_shap": "initialization_failure",
    "read_metadata": "metadata_failure",
    "server_failure": "server_failure",
    "rate_limit": "capacity_limit",
}


def failure_diagnostics(operation: str, *, request: Request | None = None, correlation: Any = None) -> dict[str, Any]:
    """Accept no exception object; project server-owned operation/category strings only."""
    operation = operation if type(operation) is str and operation in _OPERATIONS else "unknown_operation"
    diagnostic = {"event_id": str(uuid.uuid4())}
    if request is not None:
        diagnostic.update(request_diagnostics(request, getattr(request.state, "request_id", None), validation=False))
    diagnostic.update(
        event="operation_failed",
        operation=operation,
        error_category=_OPERATIONS.get(operation, "operation_failure"),
    )
    if correlation is not None:
        # Invalid identifiers are replaced before hashing. Never serialize body IDs
        # or arbitrary internal metadata, even when they contain a credential.
        diagnostic["correlation_hash"] = hashlib.sha256(safe_request_id(correlation).encode("ascii")).hexdigest()
    return diagnostic


class SafeServerErrorFilter(logging.Filter):
    """Sanitize Uvicorn failures before handlers format messages or tracebacks."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno >= logging.ERROR or record.exc_info or record.exc_text or record.stack_info:
            record.msg = "Server failure: %s"
            record.args = failure_diagnostics("server_failure")
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
            # A previous handler may have cached the formatted raw message.
            record.__dict__.pop("message", None)
        return True


def install_server_error_filter() -> None:
    logger = logging.getLogger("uvicorn.error")
    if not any(isinstance(item, SafeServerErrorFilter) for item in logger.filters):
        logger.addFilter(SafeServerErrorFilter())
