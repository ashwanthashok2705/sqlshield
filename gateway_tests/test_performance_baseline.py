"""Opt-in local benchmark output under existing fail-closed I/O guards."""

import asyncio
import json
import os
from pathlib import Path

import httpx
import pytest
from fastapi import Depends, FastAPI, Request

from gateway_tests.conftest import body_for, wire
from performance.benchmark import BenchmarkConfig, benchmark, summarize
from sqlshield_gateway import DetectionClient, Protection, ProtectionDenied
from sqlshield_gateway.alerts import AlertEngine
from sqlshield_gateway.fastapi import protect_json
from sqlshield_gateway.policy import permits, validate_verdict
from sqlshield_gateway.telemetry import Collector, SecurityEvent


def test_benchmark_units_bounds():
    assert summarize([1.0, 2.0, 3.0], 2.0, ["success", "denied", "error"])["p95_ms"] == 3.0
    with pytest.raises(ValueError):
        BenchmarkConfig(concurrency=33)
    result = asyncio.run(
        benchmark(
            "policy", lambda: asyncio.sleep(0, result="success"), BenchmarkConfig(samples=3, warmup=2, repetitions=1)
        )
    )
    assert result["runs"][0]["requests"] == result["runs"][0]["success"] == 3


def test_safe_benchmarks(settings):
    async def run():
        reports = []
        config = BenchmarkConfig(samples=40, warmup=5, repetitions=2)
        event = SecurityEvent(
            source="backend", kind="detection_completed", decision="BLOCK", prediction="SQL_INJECTION", latency_ms=5
        )
        collector, alerts = Collector(), AlertEngine()
        for _ in range(1000):
            collector.record(event.model_copy(update={"event_id": __import__("uuid").uuid4()}))

        async def validation():
            SecurityEvent.model_validate_json(event.model_dump_json())
            return "success"

        async def aggregate():
            collector.snapshot()
            return "success"

        async def evaluate():
            alerts.evaluate(collector)
            return "success"

        for name, fn in (("event_validation", validation), ("collector", aggregate), ("alerts", evaluate)):
            reports.append(await benchmark(name, fn, config))
        for name, size, scenario in (
            ("gateway_small", 8, "ALLOW"),
            ("gateway_medium", 1024, "ALLOW"),
            ("gateway_max", 8192, "ALLOW"),
            ("gateway_block", 8, "BLOCK"),
            ("gateway_timeout", 8, "timeout"),
            ("gateway_invalid", 8, "invalid"),
            ("gateway_telemetry_failure", 8, "ALLOW"),
        ):

            def respond(request, scenario=scenario):
                if scenario == "timeout":
                    raise httpx.ReadTimeout("synthetic")
                return wire({} if scenario == "invalid" else body_for(request, scenario))

            async with DetectionClient(settings, transport=httpx.MockTransport(respond)) as client:

                def sink(_, name=name):
                    if name == "gateway_telemetry_failure":
                        raise RuntimeError("synthetic")

                protection = Protection(client, event_sink=sink)

                async def inspect(protection=protection, size=size):
                    try:
                        request = object()
                        async with protection.authorize(request, "x" * size) as context:
                            await context.execute(request, noop)
                        return "success"
                    except ProtectionDenied:
                        return "denied"

                for concurrency in (1, 8):
                    reports.append(await benchmark(name, inspect, BenchmarkConfig(samples=40, concurrency=concurrency)))
        request = httpx.Request("POST", "http://fixture.invalid", json={"query": "x", "request_id": "fixture"})
        body = json.dumps(body_for(request)).encode()

        async def validate():
            validate_verdict(body, "fixture", "x")
            return "success"

        async def policy():
            permits(validate_verdict(body, "fixture", "x"))
            return "success"

        async with DetectionClient(settings, transport=httpx.MockTransport(lambda r: wire(body_for(r)))) as detector:
            protection = Protection(detector, event_sink=lambda _: None)
            dependency = protect_json(protection, field="search")
            app = FastAPI()

            @app.post("/fixture")
            async def route(request: Request, context=Depends(dependency)):
                await context.execute(request, noop)
                return {"status": "fixture"}

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app), base_url="http://fixture.invalid"
            ) as client:

                async def api():
                    assert (await client.post("/fixture", json={"search": "fixture"})).status_code == 200
                    return "success"

                for name, fn in (("validation", validate), ("policy", policy), ("fastapi", api)):
                    reports.append(await benchmark(name, fn, config))
        return reports

    async def noop(_):
        return None

    reports = asyncio.run(run())
    assert all(run["requests"] == 40 and run["error"] == 0 for report in reports for run in report["runs"])
    output = os.environ.get("SQLSHIELD_BENCHMARK_RECORD")
    if output:
        if output not in {"baseline", "after", "final"}:
            raise ValueError("Invalid report destination")
        path = Path("performance/results") / (output + ".json")
        path.parent.mkdir(exist_ok=True)
        if path.exists():
            raise ValueError("Refuse benchmark overwrite")
        path.write_text(json.dumps(reports, indent=2), encoding="utf-8")
