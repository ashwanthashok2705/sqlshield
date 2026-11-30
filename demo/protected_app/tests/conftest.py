"""Reuse existing fail-closed security guards; permit only in-memory SQLite."""

import sqlite3
from pathlib import Path

import pytest

from backend.security_tests.conftest import IsolationGuard

SUITE = Path(__file__).resolve().parent


def pytest_configure(config):
    if config.inipath != SUITE / "pytest.ini" or any(
        not Path(arg.split("::", 1)[0]).resolve().is_relative_to(SUITE) for arg in config.args
    ):
        raise pytest.UsageError("Run protected-demo tests separately with their own configuration.")
    guard = IsolationGuard()
    config._demo_guard = guard
    try:
        guard.install()
        original = sqlite3.connect

        def connect(database, *args, **kwargs):
            if database != ":memory:":
                guard.deny("non-memory SQLite")()
            return original(database, *args, **kwargs)

        guard.patch.setattr(sqlite3, "connect", connect)
    except BaseException:
        guard.close()
        raise


def pytest_unconfigure(config):
    if guard := getattr(config, "_demo_guard", None):
        guard.close()


@pytest.fixture
def isolation_guard(pytestconfig):
    return pytestconfig._demo_guard
