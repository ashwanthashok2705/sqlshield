"""Phase 9 Performance and Reliability Benchmark Suite.

Measures:
- Database connection latency (p50, p95, p99)
- Authentication latency (login, token refresh, /me verification)
- Single query detection latency breakdown (ML, Rules, Hybrid, DB persistence, Total API)
- Detection latency comparison (with persistence vs. without persistence)
- Batch detection throughput and latency across batch sizes (10, 50, 100)
- History and audit log pagination query latency
"""

import asyncio
import json
import statistics
import time
import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import text

from backend.app.core.config import settings

# Disable rate limit for benchmark execution and use NullPool
settings.RATE_LIMIT_ENABLED = False
settings.ENVIRONMENT = "testing"

from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    get_password_hash,
    hash_token,
    verify_password,
)
from backend.app.db.session import AsyncSessionLocal, async_engine
from backend.app.main import app
from backend.app.repositories.history_repo import HistoryRepository


async def benchmark_db_connection_latency(iterations: int = 50) -> dict[str, float]:
    """Measure raw database ping latency."""
    latencies = []
    async with AsyncSessionLocal() as session:
        for _ in range(iterations):
            start = time.perf_counter()
            result = await session.execute(text("SELECT 1"))
            assert result.scalar() == 1
            latencies.append((time.perf_counter() - start) * 1000.0)

    return {
        "iterations": iterations,
        "mean_ms": round(statistics.mean(latencies), 3),
        "median_ms": round(statistics.median(latencies), 3),
        "p95_ms": round(statistics.quantiles(latencies, n=20)[18], 3),
        "p99_ms": round(max(latencies), 3),
        "min_ms": round(min(latencies), 3),
        "max_ms": round(max(latencies), 3),
    }


def benchmark_auth_operations(client: TestClient, iterations: int = 30) -> dict[str, dict[str, float]]:
    """Measure authentication endpoints latency."""
    # 1. Login latency (includes Argon2id verification + JWT + Refresh Token DB write)
    login_latencies = []
    refresh_tokens = []
    access_tokens = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        resp = client.post(
            "/api/v1/auth/login",
            json={
                "username": settings.DEFAULT_ADMIN_USERNAME,
                "password": settings.DEFAULT_ADMIN_PASSWORD,
            },
        )
        assert resp.status_code == 200
        login_latencies.append((time.perf_counter() - t0) * 1000.0)
        data = resp.json()
        refresh_tokens.append(data["refresh_token"])
        access_tokens.append(data["access_token"])

    # 2. Token verification /me latency
    me_latencies = []
    for token in access_tokens[:iterations]:
        headers = {"Authorization": f"Bearer {token}"}
        t0 = time.perf_counter()
        resp = client.get("/api/v1/auth/me", headers=headers)
        assert resp.status_code == 200
        me_latencies.append((time.perf_counter() - t0) * 1000.0)

    # 3. Refresh token rotation latency
    refresh_latencies = []
    for r_tok in refresh_tokens[:iterations]:
        t0 = time.perf_counter()
        resp = client.post("/api/v1/auth/refresh", json={"refresh_token": r_tok})
        assert resp.status_code == 200
        refresh_latencies.append((time.perf_counter() - t0) * 1000.0)

    def stats(l):
        return {
            "mean_ms": round(statistics.mean(l), 3),
            "median_ms": round(statistics.median(l), 3),
            "p95_ms": round(statistics.quantiles(l, n=20)[18] if len(l) >= 20 else max(l), 3),
            "min_ms": round(min(l), 3),
            "max_ms": round(max(l), 3),
        }

    return {
        "login": stats(login_latencies),
        "me_profile": stats(me_latencies),
        "token_refresh": stats(refresh_latencies),
    }


def benchmark_detection_with_and_without_persistence(
    client: TestClient, iterations: int = 50
) -> dict[str, dict[str, float]]:
    """Compare detection performance with persistence vs stateless baseline."""
    test_queries = [
        "SELECT id, name, email FROM users WHERE department = 'Security'",
        "SELECT * FROM accounts WHERE id = 1001",
        "SELECT username FROM employees WHERE status = 'ACTIVE' ORDER BY hire_date DESC",
        "SELECT 1 FROM dual WHERE dummy = 'X'",
        "SELECT count(*) FROM audit_trail WHERE created_at >= '2026-01-01'",
    ]

    # Warmup
    for q in test_queries:
        client.post("/api/v1/detect", json={"query": q})

    # Benchmark WITH persistence (default)
    with_persistence_total = []
    ml_latencies = []
    rule_latencies = []
    for i in range(iterations):
        q = test_queries[i % len(test_queries)]
        t0 = time.perf_counter()
        resp = client.post("/api/v1/detect", json={"query": q})
        assert resp.status_code == 200
        with_persistence_total.append((time.perf_counter() - t0) * 1000.0)
        data = resp.json()
        ml_latencies.append(data["ml_result"]["inference_time_ms"])
        rule_latencies.append(data["rule_result"]["evaluation_time_ms"])

    # Benchmark WITHOUT persistence (simulated by measuring internal detection execution)
    from backend.app.services.detection_service import get_detection_service

    svc = get_detection_service()
    without_persistence_total = []
    for i in range(iterations):
        q = test_queries[i % len(test_queries)]
        t0 = time.perf_counter()
        res = svc.detect(q)
        without_persistence_total.append((time.perf_counter() - t0) * 1000.0)

    def stats(l):
        return {
            "mean_ms": round(statistics.mean(l), 3),
            "median_ms": round(statistics.median(l), 3),
            "p95_ms": round(statistics.quantiles(l, n=20)[18] if len(l) >= 20 else max(l), 3),
            "min_ms": round(min(l), 3),
            "max_ms": round(max(l), 3),
        }

    persistence_overhead = [
        w - wo for w, wo in zip(with_persistence_total, without_persistence_total, strict=False)
    ]

    return {
        "with_persistence_api": stats(with_persistence_total),
        "without_persistence_engine": stats(without_persistence_total),
        "ml_inference_time": stats(ml_latencies),
        "rule_evaluation_time": stats(rule_latencies),
        "persistence_overhead": stats(persistence_overhead),
    }


def benchmark_batch_detection_persistence(client: TestClient) -> dict[str, dict[str, float]]:
    """Measure batch detection throughput and latency across batch sizes (10, 50, 100)."""
    batch_sizes = [10, 50, 100]
    base_query = "SELECT col FROM table WHERE id = "
    results = {}

    for size in batch_sizes:
        queries = [f"{base_query}{i}" for i in range(size)]
        latencies = []
        for _ in range(5):  # 5 runs per batch size
            t0 = time.perf_counter()
            resp = client.post("/api/v1/detect/batch", json={"queries": queries})
            assert resp.status_code == 200
            latencies.append((time.perf_counter() - t0) * 1000.0)

        mean_total = statistics.mean(latencies)
        results[f"batch_{size}"] = {
            "batch_size": size,
            "mean_total_ms": round(mean_total, 3),
            "per_query_ms": round(mean_total / size, 3),
            "throughput_queries_per_sec": round((size / (mean_total / 1000.0)), 2),
            "min_ms": round(min(latencies), 3),
            "max_ms": round(max(latencies), 3),
        }

    return results


def benchmark_history_and_audit_queries(client: TestClient) -> dict[str, dict[str, float]]:
    """Measure query performance for history and audit logs."""
    # Obtain admin token
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    token = resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # History list queries
    hist_latencies = []
    for page in [1, 2, 3]:
        for _ in range(5):
            t0 = time.perf_counter()
            r = client.get(f"/api/v1/history?page={page}&size=20", headers=headers)
            assert r.status_code == 200
            hist_latencies.append((time.perf_counter() - t0) * 1000.0)

    # Filtered history queries
    filtered_latencies = []
    for _ in range(10):
        t0 = time.perf_counter()
        r = client.get("/api/v1/history?decision=ALLOW&size=20", headers=headers)
        assert r.status_code == 200
        filtered_latencies.append((time.perf_counter() - t0) * 1000.0)

    # Audit log queries
    audit_latencies = []
    for _ in range(10):
        t0 = time.perf_counter()
        r = client.get("/api/v1/audit-logs?size=20", headers=headers)
        assert r.status_code == 200
        audit_latencies.append((time.perf_counter() - t0) * 1000.0)

    def stats(l):
        return {
            "mean_ms": round(statistics.mean(l), 3),
            "median_ms": round(statistics.median(l), 3),
            "p95_ms": round(statistics.quantiles(l, n=20)[18] if len(l) >= 20 else max(l), 3),
            "min_ms": round(min(l), 3),
            "max_ms": round(max(l), 3),
        }

    return {
        "history_paginated": stats(hist_latencies),
        "history_filtered": stats(filtered_latencies),
        "audit_logs_paginated": stats(audit_latencies),
    }


async def run_all_benchmarks():
    print("=" * 70)
    print("SQLShield Phase 9 Performance and Reliability Benchmark Suite")
    print("=" * 70)

    print("\n1. Measuring Database Connection Latency (50 iterations)...")
    db_conn = await benchmark_db_connection_latency(50)
    print(f"   DB Ping Latency: Mean={db_conn['mean_ms']}ms, P95={db_conn['p95_ms']}ms, Min={db_conn['min_ms']}ms")

    with TestClient(app) as client:
        print("\n2. Measuring Authentication Latency (30 iterations)...")
        auth_perf = benchmark_auth_operations(client, 30)
        print(f"   Login Latency: Mean={auth_perf['login']['mean_ms']}ms, P95={auth_perf['login']['p95_ms']}ms")
        print(f"   /me Profile Latency: Mean={auth_perf['me_profile']['mean_ms']}ms, P95={auth_perf['me_profile']['p95_ms']}ms")
        print(f"   Token Refresh Latency: Mean={auth_perf['token_refresh']['mean_ms']}ms, P95={auth_perf['token_refresh']['p95_ms']}ms")

        print("\n3. Measuring Detection Latency Breakdown (50 iterations)...")
        det_perf = benchmark_detection_with_and_without_persistence(client, 50)
        print(f"   API with Persistence: Mean={det_perf['with_persistence_api']['mean_ms']}ms, P95={det_perf['with_persistence_api']['p95_ms']}ms")
        print(f"   Engine without Persistence: Mean={det_perf['without_persistence_engine']['mean_ms']}ms, P95={det_perf['without_persistence_engine']['p95_ms']}ms")
        print(f"   ML Inference Time: Mean={det_perf['ml_inference_time']['mean_ms']}ms")
        print(f"   Rule Evaluation Time: Mean={det_perf['rule_evaluation_time']['mean_ms']}ms")
        print(f"   Persistence Overhead: Mean={det_perf['persistence_overhead']['mean_ms']}ms")

        print("\n4. Measuring Batch Detection Throughput Across Batch Sizes...")
        batch_perf = benchmark_batch_detection_persistence(client)
        for k, v in batch_perf.items():
            print(f"   {k}: Total={v['mean_total_ms']}ms, Per Query={v['per_query_ms']}ms, Throughput={v['throughput_queries_per_sec']} queries/sec")

        print("\n5. Measuring History & Audit Log Query Performance...")
        query_perf = benchmark_history_and_audit_queries(client)
        print(f"   History Paginated: Mean={query_perf['history_paginated']['mean_ms']}ms, P95={query_perf['history_paginated']['p95_ms']}ms")
        print(f"   History Filtered: Mean={query_perf['history_filtered']['mean_ms']}ms, P95={query_perf['history_filtered']['p95_ms']}ms")
        print(f"   Audit Logs Paginated: Mean={query_perf['audit_logs_paginated']['mean_ms']}ms, P95={query_perf['audit_logs_paginated']['p95_ms']}ms")

    full_results = {
        "timestamp": datetime.now(UTC).isoformat(),
        "database_connection": db_conn,
        "authentication": auth_perf,
        "detection_persistence_comparison": det_perf,
        "batch_detection": batch_perf,
        "queries": query_perf,
    }

    with open("ml/artifacts/phase9_benchmark_results.json", "w") as f:
        json.dump(full_results, f, indent=2)
    print("\nBenchmark results successfully exported to ml/artifacts/phase9_benchmark_results.json")


if __name__ == "__main__":
    asyncio.run(run_all_benchmarks())
