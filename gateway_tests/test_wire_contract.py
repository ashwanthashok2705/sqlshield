import ast
import sys
from pathlib import Path

import pytest

from gateway_tests.conftest import body_for, wire
from sqlshield_gateway import DetectionClient
from sqlshield_gateway.policy import validate_verdict
from sqlshield_gateway.schemas import DetectionResponse


def test_sdk_does_not_import_backend_or_ml():
    assert "backend.app" not in sys.modules
    assert not any(n == "ml" or n.startswith("ml.") for n in sys.modules)
    root = Path(__file__).resolve().parents[1]
    for path in (root / "sqlshield_gateway").glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith(("backend", "demo", "ml"))


def test_backend_and_demo_share_contract_and_policy():
    from backend.app.schemas.detection import DetectionResponse as BackendResponse
    from demo.protected_app.gateway import validate_verdict as demo_validate

    assert BackendResponse is DetectionResponse
    assert demo_validate is validate_verdict


def test_real_info_severity_is_supported(settings):
    import asyncio

    import httpx

    def handler(request):
        body = body_for(request)
        body["rule_result"].update(
            {
                "match_count": 1,
                "is_malicious": True,
                "highest_severity": "INFO",
                "matched": True,
                "matches": [
                    {
                        "rule_id": "synthetic",
                        "rule_name": "Synthetic",
                        "category": "TEST",
                        "severity": "INFO",
                        "confidence": 0.1,
                        "matched_pattern": "test",
                        "evidence_summary": "synthetic",
                    }
                ],
            }
        )
        return wire(body)

    async def run():
        async with DetectionClient(settings, transport=httpx.MockTransport(handler)) as client:
            return await client.inspect("Notebook")

    assert asyncio.run(run()).action.value == "PERMIT"


def test_guarded_external_operations_are_impossible(pytestconfig):
    import socket
    import sqlite3

    import joblib
    import psycopg2

    guard = pytestconfig._gateway_guard
    for attempt in (
        lambda: socket.create_connection(("database.invalid", 5432)),
        lambda: psycopg2.connect(),
        lambda: sqlite3.connect("unapproved.sqlite3"),
        lambda: joblib.load("unapproved.joblib"),
    ):
        with pytest.raises(guard.error_type):
            attempt()


def test_distribution_contains_only_sdk():
    import tomllib

    root = Path(__file__).resolve().parents[1]
    config = tomllib.loads((root / "pyproject.toml").read_text())
    assert config["tool"]["setuptools"]["packages"]["find"]["include"] == ["sqlshield_gateway*"]
    assert config["project"]["dependencies"] == ["httpx==0.27.0", "pydantic>=2.7.4,<3"]
    # All declared public exports exist; no packaging build/install is executed.
    import sqlshield_gateway

    assert all(hasattr(sqlshield_gateway, name) for name in sqlshield_gateway.__all__)


def test_readme_example_python_syntax():
    import re

    text = (Path(__file__).resolve().parents[1] / "sqlshield_gateway/README.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```python\s*\n(.*?)```", text, re.S)
    assert len(blocks) == 3  # Phase 14 added the optional telemetry example.
    for block in blocks:
        ast.parse(block)
