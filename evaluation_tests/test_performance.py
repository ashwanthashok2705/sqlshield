"""Reviewed source-only rule benchmark under existing artifact-free guard."""

import asyncio
import json
import os
from pathlib import Path

from performance.benchmark import BenchmarkConfig, benchmark


def test_source_rules_benchmark():
    from ml.src.rules.rule_engine import RuleEngine

    engine = RuleEngine()

    async def operation():
        engine.analyze("' OR 1=1 --", dbms_context="ANY")
        return "success"

    result = asyncio.run(benchmark("source_rules", operation, BenchmarkConfig(samples=20)))
    assert all(r["success"] == 20 for r in result["runs"])
    if os.environ.get("SQLSHIELD_BENCHMARK_RECORD") == "after":
        path = Path("performance/results/source_rules.json")
        if path.exists():
            raise ValueError("Refuse overwrite")
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")
