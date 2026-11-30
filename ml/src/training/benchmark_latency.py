"""SQLShield Inference Latency & Performance Benchmarker.

Measures single-query and batch inference latency percentiles (P50, P95, P99),
throughput (QPS), and model memory footprints.
"""

import time
import os
import sys
from typing import Dict, Any, List, Optional
import numpy as np
import scipy.sparse as sp


class LatencyBenchmarker:
    """Measures model inference latency percentiles and throughput."""

    @staticmethod
    def measure_single_query_latency(
        model: Any,
        sample_matrix: sp.csr_matrix,
        num_warmup: int = 50,
        num_iterations: int = 500,
    ) -> Dict[str, float]:
        """Measures single-query inference latency percentiles in milliseconds."""
        # Extract a single sample row as a 1xN CSR matrix
        single_row = sample_matrix[0:1].copy()

        # Warm-up runs to ensure JIT/caching stability
        for _ in range(num_warmup):
            if hasattr(model, "predict_proba"):
                _ = model.predict_proba(single_row)
            else:
                _ = model.predict(single_row)

        latencies_ms = []
        for _ in range(num_iterations):
            t0 = time.perf_counter()
            if hasattr(model, "predict_proba"):
                _ = model.predict_proba(single_row)
            else:
                _ = model.predict(single_row)
            t1 = time.perf_counter()
            latencies_ms.append((t1 - t0) * 1000.0)

        latencies = np.array(latencies_ms)
        return {
            "mean_ms": float(np.mean(latencies)),
            "std_ms": float(np.std(latencies)),
            "min_ms": float(np.min(latencies)),
            "p50_ms": float(np.percentile(latencies, 50)),
            "p90_ms": float(np.percentile(latencies, 90)),
            "p95_ms": float(np.percentile(latencies, 95)),
            "p99_ms": float(np.percentile(latencies, 99)),
            "max_ms": float(np.max(latencies)),
            "iterations": num_iterations,
        }

    @staticmethod
    def measure_batch_throughput(
        model: Any,
        matrix: sp.csr_matrix,
        batch_sizes: Optional[List[int]] = None,
    ) -> Dict[str, Any]:
        """Measures batch latency and throughput (queries per second) across various batch sizes."""
        if batch_sizes is None:
            batch_sizes = [1, 10, 50, 100, 500]

        total_samples = matrix.shape[0]
        results = {}

        for b_size in batch_sizes:
            if b_size > total_samples:
                continue
            batch = matrix[:b_size]

            # Warm-up
            for _ in range(5):
                if hasattr(model, "predict_proba"):
                    _ = model.predict_proba(batch)
                else:
                    _ = model.predict(batch)

            timings = []
            for _ in range(50):
                t0 = time.perf_counter()
                if hasattr(model, "predict_proba"):
                    _ = model.predict_proba(batch)
                else:
                    _ = model.predict(batch)
                t1 = time.perf_counter()
                timings.append(t1 - t0)

            mean_sec = np.mean(timings)
            qps = b_size / mean_sec if mean_sec > 0 else 0.0
            results[f"batch_{b_size}"] = {
                "batch_size": b_size,
                "latency_ms": float(mean_sec * 1000.0),
                "throughput_qps": float(qps),
            }

        return results
