"""Comprehensive Performance and Latency Benchmark for SQLShield Phase 7.

Measures single-query latency, batch latency, and throughput (QPS) across:
1. Supervised ML only (Phase 4)
2. Rule Engine only (Phase 5)
3. Phase 6 Hybrid Engine (ML + Rules)
4. Phase 7 Isolation Forest Anomaly Detection (Standalone)
5. Phase 7 Hybrid Engine in Observation Mode (ML + Rules + Anomaly)
6. SHAP Explainability Engine (Local Attributions)
7. Process Memory Footprint
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.abspath("."))

import numpy as np
import pandas as pd
import psutil

from ml.src.anomaly.isolation_forest_detector import IsolationForestDetector
from ml.src.config import default_config
from ml.src.explainability.shap_explainer import SQLShieldSHAPExplainer
from ml.src.hybrid.hybrid_engine import HybridDetectionEngine
from ml.src.hybrid.ml_adapter import MLModelAdapter
from ml.src.hybrid.rule_adapter import RuleEngineAdapter


def run_benchmarks() -> None:
    print("=" * 85)
    print("SQLShield Phase 7: Performance and Latency Benchmarking")
    print("=" * 85)

    process = psutil.Process(os.getpid())
    initial_mem_mb = process.memory_info().rss / (1024 * 1024)
    print(f"Initial process memory: {initial_mem_mb:.2f} MB")

    # 1. Load benchmark queries from Dataset A Validation metadata
    val_meta_path = os.path.join(default_config.processed_dir, "dataset_a", "val_metadata.parquet")
    df_val = pd.read_parquet(val_meta_path)
    val_queries = [str(q) for q in df_val["raw_query"].tolist()[:1000]]
    n_batch = len(val_queries)

    single_query = val_queries[0]
    print(f"Loaded {n_batch} benchmark queries from validation set.")
    print(f"Sample query: {single_query[:80]}...")

    # Initialize all components
    print("\nInitializing components...")
    ml_adapter = MLModelAdapter()
    rule_adapter = RuleEngineAdapter()
    iso_detector = IsolationForestDetector()
    hybrid_p6 = HybridDetectionEngine(enable_anomaly_detection=False)
    hybrid_p7 = HybridDetectionEngine(enable_anomaly_detection=True)
    shap_explainer = SQLShieldSHAPExplainer()

    mem_after_init_mb = process.memory_info().rss / (1024 * 1024)
    print(f"Process memory after component initialization: {mem_after_init_mb:.2f} MB (Delta: +{mem_after_init_mb - initial_mem_mb:.2f} MB)")

    # Warmup runs
    print("\nWarming up caches and JIT...")
    for _ in range(10):
        ml_adapter.predict(single_query)
        rule_adapter.evaluate(single_query)
        iso_detector.predict(single_query)
        hybrid_p6.analyze(single_query)
        hybrid_p7.analyze(single_query)
        shap_explainer.explain_query(single_query)

    n_single_iters = 200

    def benchmark_single(name, fn):
        latencies = []
        for _ in range(n_single_iters):
            t0 = time.perf_counter()
            fn(single_query)
            latencies.append((time.perf_counter() - t0) * 1000.0)
        p50 = float(np.percentile(latencies, 50))
        p95 = float(np.percentile(latencies, 95))
        p99 = float(np.percentile(latencies, 99))
        mean_l = float(np.mean(latencies))
        qps = 1000.0 / mean_l
        return {
            "name": name,
            "mean_latency_ms": round(mean_l, 4),
            "p50_latency_ms": round(p50, 4),
            "p95_latency_ms": round(p95, 4),
            "p99_latency_ms": round(p99, 4),
            "single_qps": round(qps, 2),
        }

    def benchmark_batch(name, fn, batch_data):
        count = len(batch_data)
        t0 = time.perf_counter()
        fn(batch_data)
        elapsed_sec = time.perf_counter() - t0
        total_ms = elapsed_sec * 1000.0
        per_query_ms = total_ms / count
        qps = count / elapsed_sec
        return {
            "name": name,
            "batch_size": count,
            "total_elapsed_ms": round(total_ms, 2),
            "latency_per_query_ms": round(per_query_ms, 4),
            "batch_qps": round(qps, 2),
        }

    print(f"\nRunning single-query latency benchmarks (N={n_single_iters} trials)...")
    single_benchmarks = [
        benchmark_single("1. ML-Only (Phase 4)", ml_adapter.predict),
        benchmark_single("2. Rules-Only (Phase 5)", rule_adapter.evaluate),
        benchmark_single("3. Phase 6 Hybrid (ML + Rules)", hybrid_p6.analyze),
        benchmark_single("4. Phase 7 Isolation Forest (Standalone)", iso_detector.predict),
        benchmark_single("5. Phase 7 Hybrid in Observation Mode", hybrid_p7.analyze),
        benchmark_single("6. SHAP Explanation (Single Query)", shap_explainer.explain_query),
    ]

    print("\nRunning batch throughput benchmarks (N=1000 queries, SHAP N=100 queries)...")
    batch_benchmarks = [
        benchmark_batch("1. ML-Only Batch (Phase 4)", ml_adapter.predict_batch, val_queries),
        benchmark_batch("2. Rules-Only Batch (Phase 5)", rule_adapter.evaluate_batch, val_queries),
        benchmark_batch("3. Phase 6 Hybrid Batch", hybrid_p6.analyze_batch, val_queries),
        benchmark_batch("4. Phase 7 Isolation Forest Batch", iso_detector.predict_batch, val_queries),
        benchmark_batch("5. Phase 7 Hybrid Observation Batch", hybrid_p7.analyze_batch, val_queries),
        benchmark_batch("6. SHAP Explanation Batch", shap_explainer.explain_batch, val_queries[:100]),
    ]

    final_mem_mb = process.memory_info().rss / (1024 * 1024)

    # Display Results Table
    print("\n" + "=" * 95)
    print("SINGLE QUERY LATENCY BENCHMARKS (P50 / P95 / P99):")
    print("=" * 95)
    print(f"{'Component':<40} | {'Mean (ms)':<10} | {'P50 (ms)':<10} | {'P95 (ms)':<10} | {'P99 (ms)':<10} | {'QPS':<10}")
    print("-" * 95)
    for b in single_benchmarks:
        print(f"{b['name']:<40} | {b['mean_latency_ms']:<10.4f} | {b['p50_latency_ms']:<10.4f} | {b['p95_latency_ms']:<10.4f} | {b['p99_latency_ms']:<10.4f} | {b['single_qps']:<10.1f}")

    print("\n" + "=" * 95)
    print("BATCH THROUGHPUT BENCHMARKS (Vectorized Execution):")
    print("=" * 95)
    print(f"{'Component':<40} | {'Batch Size':<10} | {'Per-Query (ms)':<16} | {'Throughput (QPS)':<16}")
    print("-" * 95)
    for b in batch_benchmarks:
        print(f"{b['name']:<40} | {b['batch_size']:<10} | {b['latency_per_query_ms']:<16.4f} | {b['batch_qps']:<16.1f}")

    print(f"\nFinal Memory Footprint: {final_mem_mb:.2f} MB (Peak RSS: {process.memory_info().peak_wset / (1024 * 1024):.2f} MB)")

    # Save to JSON artifact
    bench_results = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python_version": sys.version,
            "sample_query_count": n_batch,
            "single_benchmark_trials": n_single_iters,
        },
        "memory_usage_mb": {
            "initial": round(initial_mem_mb, 2),
            "post_initialization": round(mem_after_init_mb, 2),
            "final": round(final_mem_mb, 2),
        },
        "single_query_benchmarks": single_benchmarks,
        "batch_throughput_benchmarks": batch_benchmarks,
    }

    out_path = os.path.join(default_config.artifacts_dir, "phase7_performance_benchmark.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(bench_results, f, indent=2)
    print(f"\nSaved comprehensive benchmark artifact to: {out_path}")


if __name__ == "__main__":
    run_benchmarks()
