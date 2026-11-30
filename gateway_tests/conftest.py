"""Install fail-closed I/O guards before SDK imports and test collection."""

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from backend.security_tests.conftest import IsolationGuard

SUITE = Path(__file__).resolve().parent
KEY = "SYNTHETIC_gateway_SERVICE_key_0123456789abcdefXYZ"
PRIVATE = "SYNTHETIC_private_SQL_PASSWORD_TOKEN"


def pytest_configure(config):
    if config.inipath != SUITE / "pytest.ini" or any(
        not Path(arg.split("::", 1)[0]).resolve().is_relative_to(SUITE) for arg in config.args
    ):
        raise pytest.UsageError("Run gateway tests separately using gateway_tests/pytest.ini.")
    guard = IsolationGuard()
    config._gateway_guard = guard
    try:
        guard.install()
        original = sqlite3.connect

        def memory_only(database, *args, **kwargs):
            if database != ":memory:":
                guard.deny("non-memory SQLite")()
            return original(database, *args, **kwargs)

        guard.patch.setattr(sqlite3, "connect", memory_only)
    except BaseException:
        guard.close()
        raise


def pytest_unconfigure(config):
    if guard := getattr(config, "_gateway_guard", None):
        guard.close()


@pytest.fixture
def settings():
    from pydantic import SecretStr

    from sqlshield_gateway import GatewaySettings

    return GatewaySettings(endpoint="http://127.0.0.1:8001/api/v1/detect", service_key=SecretStr(KEY))


def body_for(request, decision="ALLOW"):
    from sqlshield_gateway.schemas import DetectionResponse

    payload = json.loads(request.content)
    return DetectionResponse(
        request_id=payload["request_id"],
        timestamp=datetime.now(UTC),
        status="success",
        input_length=len(payload["query"]),
        hybrid_risk_score=0.0,
        risk_level="LOW",
        decision=decision,
        decision_explanation="Synthetic contract",
        is_blocked=decision == "BLOCK",
        total_latency_ms=0.0,
        degraded_mode=False,
        evidence={},
        ml_result={
            "model_id": "synthetic",
            "model_version": "test",
            "predicted_class": 0,
            "malicious_probability": 0.01,
            "confidence": 0.99,
            "inference_time_ms": 0.0,
            "status": "available",
        },
        rule_result={
            "is_malicious": False,
            "match_count": 0,
            "highest_severity": "NONE",
            "evaluation_time_ms": 0.0,
            "status": "available",
        },
    ).model_dump(mode="json")


def wire(body, *, status=200, headers=None):
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    return httpx.Response(
        status, stream=httpx.ByteStream(body), headers={"Content-Type": "application/json", **(headers or {})}
    )
