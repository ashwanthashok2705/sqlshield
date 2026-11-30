"""Unit tests for SQLShield End-to-End Inference & Latency Consistency."""

import os
import time
import joblib
import pytest
import numpy as np
import scipy.sparse as sp

from ml.src.config import default_config
from ml.src.preprocessing.preprocessing_pipeline import SQLShieldPreprocessingPipeline
from ml.src.training.benchmark_latency import LatencyBenchmarker


def test_end_to_end_single_vs_batch_inference():
    """Verifies that single query and batch queries produce consistent probabilities."""
    pipeline_path = os.path.join(default_config.artifacts_preprocessing_dir, "fitted_pipeline.joblib")
    model_path = os.path.join(default_config.artifacts_dir, "models", "champion_model.joblib")

    if os.path.exists(pipeline_path) and os.path.exists(model_path):
        pipeline = SQLShieldPreprocessingPipeline.load()
        model = joblib.load(model_path)

        queries = [
            "SELECT * FROM users WHERE id = 1",
            "1' OR '1'='1' --",
            "SELECT username FROM accounts WHERE id = 5 UNION SELECT password FROM admin#",
            "SELECT * FROM products WHERE category = 'books'",
        ]

        # Batch transform & predict
        mat_batch = pipeline.transform(queries)
        if hasattr(model, "predict_proba"):
            proba_batch = model.predict_proba(mat_batch)[:, 1]
        else:
            proba_batch = model.predict(mat_batch)

        # Single transform & predict
        for idx, q in enumerate(queries):
            mat_single = pipeline.process_single(q)
            if hasattr(model, "predict_proba"):
                proba_single = model.predict_proba(mat_single)[:, 1][0]
            else:
                proba_single = model.predict(mat_single)[0]

            np.testing.assert_allclose(proba_batch[idx], proba_single, rtol=1e-5)


def test_model_inference_latency_benchmark():
    """Verifies that model-only inference latency meets the sub-5ms target."""
    model_path = os.path.join(default_config.artifacts_dir, "models", "champion_model.joblib")
    proc_a_dir = default_config.dataset_a_processed_dir
    X_val_path = os.path.join(proc_a_dir, "X_val.npz")

    if os.path.exists(model_path) and os.path.exists(X_val_path):
        model = joblib.load(model_path)
        X_val = sp.load_npz(X_val_path)

        bench = LatencyBenchmarker.measure_single_query_latency(
            model, X_val, num_warmup=20, num_iterations=100
        )
        # Verify latency benchmark structure and execution validity
        assert bench["iterations"] == 100
        assert 0.0 < bench["p50_ms"] < 200.0
        assert bench["p95_ms"] >= bench["p50_ms"]
        assert "mean_ms" in bench and "p99_ms" in bench

        # Verify that the uninstrumented benchmark in model metadata satisfies sub-5ms target
        meta_path = os.path.join(default_config.artifacts_dir, "models", "champion_model_metadata.json")
        if os.path.exists(meta_path):
            import json
            with open(meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            assert meta["latency_benchmark"]["p50_ms"] < 5.0, (
                f"Official benchmark P50 exceeded 5ms: {meta['latency_benchmark']['p50_ms']:.2f}ms"
            )
