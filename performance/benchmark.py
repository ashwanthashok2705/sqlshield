"""Bounded injected workloads. Fixture timing is never a production latency claim."""

import asyncio
import math
import platform
import statistics
import time
import tracemalloc
from dataclasses import dataclass


@dataclass(frozen=True)
class BenchmarkConfig:
    samples: int = 50
    warmup: int = 5
    concurrency: int = 1
    repetitions: int = 2

    def __post_init__(self):
        for value, low, high in (
            (self.samples, 1, 1000),
            (self.warmup, 0, 100),
            (self.concurrency, 1, 32),
            (self.repetitions, 1, 5),
        ):
            if type(value) is not int or not low <= value <= high:
                raise ValueError("Invalid bounded benchmark configuration")


def summarize(latencies, elapsed, outcomes):
    if not latencies or any(not math.isfinite(v) or v < 0 for v in latencies) or elapsed <= 0:
        raise ValueError("Invalid benchmark observations")
    ordered = sorted(latencies)
    return {
        "requests": len(ordered),
        **{k: outcomes.count(k) for k in ("success", "denied", "error")},
        "throughput_rps": len(ordered) / elapsed,
        "mean_ms": statistics.mean(ordered),
        "median_ms": statistics.median(ordered),
        "max_ms": ordered[-1],
        **{f"p{p}_ms": ordered[math.ceil(len(ordered) * p / 100) - 1] for p in (50, 95, 99)},
    }


async def benchmark(name, operation, config=BenchmarkConfig()):
    """Fixed worker count, no task per sample. Caller supplies safe cooperative work.

    No retries, exception text, external runtime loader or unstable CI timing gate.
    Peak allocations include harness and workload, not native allocations or RSS.
    """
    if name not in {
        "validation",
        "policy",
        "gateway_small",
        "gateway_medium",
        "gateway_max",
        "gateway_block",
        "gateway_timeout",
        "gateway_invalid",
        "gateway_telemetry_failure",
        "fastapi",
        "event_validation",
        "collector",
        "alerts",
        "audit_mock",
        "source_rules",
    }:
        raise ValueError("Unknown workload")

    async def invoke():
        try:
            async with asyncio.timeout(5):
                outcome = await operation()
            return outcome if outcome in {"success", "denied", "error"} else "error"
        except Exception:
            return "error"

    for _ in range(config.warmup):
        await invoke()
    runs = []
    for _ in range(config.repetitions):
        timings, outcomes = [], []
        remaining = config.samples

        async def worker(timings=timings, outcomes=outcomes):
            nonlocal remaining
            while remaining:
                remaining -= 1
                start = time.perf_counter()
                outcome = await invoke()
                timings.append((time.perf_counter() - start) * 1000)
                outcomes.append(outcome)

        tracemalloc.start()
        start = time.perf_counter()
        try:
            await asyncio.gather(*(worker() for _ in range(config.concurrency)))
            elapsed = time.perf_counter() - start
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        runs.append({**summarize(timings, elapsed, outcomes), "peak_python_bytes": peak})
    return {
        "name": name,
        "measurement": "isolated_fixture",
        "config": vars(config),
        "environment": {"python": platform.python_version(), "os": platform.system()},
        "runs": runs,
    }
