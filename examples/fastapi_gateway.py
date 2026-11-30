"""Embeddable example: application authentication is a required dependency.

No app, credentials, connection, SQLite or network is created on import.
The in-memory catalog is deliberately disposable, not a production database.
"""

import sqlite3
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, FastAPI, Request

from sqlshield_gateway import (
    DetectionClient,
    EnforcementContext,
    GatewayConfigurationError,
    GatewaySettings,
    Protection,
)
from sqlshield_gateway.fastapi import protect_json


def search_catalog(text: str) -> list[dict[str, str | int]]:
    """Only called by context.execute; all SQL text is constant and values bound."""
    connection = sqlite3.connect(":memory:")
    try:
        with connection:
            connection.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            connection.executemany("INSERT INTO products VALUES (?, ?)", [(1, "Notebook"), (2, "Coffee mug")])
            literal = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            rows = connection.execute(
                "SELECT id, name FROM products WHERE name LIKE ? ESCAPE '\\' ORDER BY id LIMIT ?",
                ("%" + literal + "%", 20),
            ).fetchall()
            return [{"id": row[0], "name": row[1]} for row in rows]
    finally:
        connection.close()


def create_app(settings: GatewaySettings, authenticate: Callable, *, detector_transport=None) -> FastAPI:
    """Supply the application's existing auth dependency; do not expose credentials."""
    if not callable(authenticate):
        raise GatewayConfigurationError("An application authentication dependency is required.")
    client = DetectionClient(settings, transport=detector_transport)
    protection = Protection(client)
    app = FastAPI(lifespan=protection.lifespan)
    require_protection = protect_json(protection, field="search", max_body_bytes=2048)

    @app.post("/search", dependencies=[Depends(authenticate)])
    async def search(request: Request, context: Annotated[EnforcementContext, Depends(require_protection)]):
        rows = await context.execute(request, search_catalog)
        return {
            "correlation_id": context.correlation_id,
            "decision": context.verdict.decision.value,
            "outcome": context.verdict.action.value,
            "executed": True,
            "results": rows,
        }

    return app
