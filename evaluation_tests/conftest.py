"""Artifact-free evaluation guard; only reviewed source-only rules may import."""

import pickle
import sqlite3
from pathlib import Path

import pytest

from backend.security_tests.conftest import IsolationGuard

SUITE = Path(__file__).resolve().parent


class EvaluationGuard(IsolationGuard):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {"ml", "ml.src"} or fullname.startswith(("ml.evaluation", "ml.src.rules")):
            return None
        if fullname.split(".")[0] in {"scipy", "pandas", "pyarrow"}:
            self.deny("scientific/data library import during isolated tests")()
        return super().find_spec(fullname, path, target)


def pytest_configure(config):
    if config.inipath != SUITE / "pytest.ini" or any(
        not Path(arg.split("::", 1)[0]).resolve().is_relative_to(SUITE) for arg in config.args
    ):
        raise pytest.UsageError("Run evaluation tests separately using evaluation_tests/pytest.ini.")
    guard = EvaluationGuard()
    config._evaluation_guard = guard
    try:
        guard.install()
        guard.patch.setattr(sqlite3, "connect", guard.deny("any SQLite"))
        guard.patch.setattr(pickle, "load", guard.deny("pickle loading"))
        guard.patch.setattr(pickle, "loads", guard.deny("pickle loading"))
        import numpy

        guard.patch.setattr(numpy, "load", guard.deny("array loading"))
    except BaseException:
        guard.close()
        raise


def pytest_unconfigure(config):
    if guard := getattr(config, "_evaluation_guard", None):
        guard.close()
