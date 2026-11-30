"""Artifact-enabled ML suites require a deliberate separate invocation."""

import os

import pytest

if os.environ.get("SQLSHIELD_RUN_ARTIFACT_TESTS") != "1":
    raise pytest.UsageError(
        "ML suites require explicit SQLSHIELD_RUN_ARTIFACT_TESTS=1; review artifact/write effects first."
    )
