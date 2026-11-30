"""Pytest Test Configuration and Fixtures."""

import asyncio
import os
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from backend.testing.integration_policy import UnsafeTestConfiguration, integration_environment

# Run before Settings/app imports. Never load .env to select a database.
try:
    os.environ.update(integration_environment(os.environ))
except UnsafeTestConfiguration as exc:
    raise pytest.UsageError(str(exc)) from None

from backend.app.core.config import settings  # noqa: E402 - explicit test target must be selected first

# Enforce testing environment for NullPool behavior
settings.ENVIRONMENT = "testing"

from backend.app.db.session import async_engine  # noqa: E402 - testing must be set before engine creation
from backend.app.main import app  # noqa: E402 - testing must be set before app import


@pytest.fixture(scope="module")
def client() -> Generator[TestClient, None, None]:
    """Legacy integration scenarios explicitly exercise local anonymous demo mode."""
    if os.environ.get("SQLSHIELD_RUN_ARTIFACT_TESTS") != "1":
        pytest.fail("Production-lifespan API integration also requires SQLSHIELD_RUN_ARTIFACT_TESTS=1.")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(settings, "ALLOW_ANONYMOUS_DETECTION", True)
        with TestClient(app) as test_client:
            yield test_client
    # Clean up engine connections after module finishes
    try:
        asyncio.run(async_engine.dispose())
    except Exception:
        pass
