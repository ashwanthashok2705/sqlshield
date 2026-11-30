import ast
import importlib
import pickle
import socket
import sqlite3
import sys
from pathlib import Path

import joblib
import pytest


def test_imports_do_not_start_application_or_load_models():
    for name in (
        "data",
        "metrics",
        "adapters",
        "runner",
        "corpus",
        "repository",
        "provenance",
        "reporting",
        "__main__",
    ):
        importlib.import_module("ml.evaluation." + name)
    assert "ml.src.config" not in sys.modules and "backend.app.main" not in sys.modules
    assert "ml.src.hybrid.ml_adapter" not in sys.modules
    assert "ml.src.anomaly.isolation_forest_detector" not in sys.modules
    root = Path(__file__).resolve().parents[1]
    for path in (root / "ml/evaluation").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "compile"}


def test_guard_cannot_be_silently_swallowed(pytestconfig):
    import numpy
    import psycopg2

    guard = pytestconfig._evaluation_guard
    for action in (
        lambda: socket.create_connection(("database.invalid", 5432)),
        lambda: psycopg2.connect(),
        lambda: sqlite3.connect(":memory:"),
        lambda: joblib.load("blocked.joblib"),
        lambda: pickle.loads(b"untrusted"),
        lambda: numpy.load("blocked.npy"),
        lambda: importlib.import_module("ml.src.hybrid.hybrid_engine"),
    ):
        with pytest.raises(guard.error_type):
            action()
