"""Comprehensive Hybrid Evaluation Script for SQLShield Phase 6.

Executes evaluations across:
1. Dataset A Validation Set (9,023 samples) - Parameter verification
2. Dataset A Held-Out Test Set (10,484 samples) - Final locked evaluation
3. Dataset D Diagnostic Sample (54,792 samples) - 4-way overlap & attack family analysis
4. Latency and Throughput Benchmarks - Single query P50/P95/P99, batch QPS
5. Disagreement Analysis - ML vs Rule signal divergence
"""

import json
import os
import sys
import time
from collections import Counter
from typing import Any, Dict, List

import numpy as np
import pandas as pd
import scipy.sparse as sp

sys.path.insert(0, os.path.abspath("."))

from ml.src.config import default_config
from ml.src.hybrid import (
    ComponentStatus,
    Decision,
    HybridDetectionEngine,
    HybridRiskConfig,
    MLDetectionResult,
    PolicyConfig,
    RiskLevel,
)


def compute_metrics(preds: np.ndarray, y_true: np.ndarray) -> Dict[str, Any]:
    """Compute standard classification metrics."""
    tp = int(np.sum((preds == 1) & (y_true == 1)))
    fp = int(np.sum((preds == 1) & (y_true == 0)))
    tn = int(np.sum((preds == 0) & (y_true == 0)))
    fn = int(np.sum((preds == 0) & (y_true == 1)))

    total = len(y_true)
    acc = (tp + tn) / total if total > 0 else 0.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    bal_acc = (rec + spec) / 2.0

    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "specificity": spec,
        "fpr": fpr,
        "fnr": fnr,
        "balanced_accuracy": bal_acc,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "total": total,
    }


def evaluate_dataset_a(engine: HybridDetectionEngine, split: str = "val") -> Dict[str, Any]:
    """Evaluate hybrid engine on Dataset A split (val or test)."""
    meta_path = os.path.join(default_config.dataset_a_processed_dir, f"{split}_metadata.parquet")
    y_path = os.path.join(default_config.dataset_a_processed_dir, f"y_{split}.npy")

    df = pd.read_parquet(meta_path)
    y_true = np.load(y_path)
    queries = df["raw_query"].tolist()

    print(f"\nEvaluating Dataset A ({split.upper()}) - {len(queries)} samples...")

    # Run batch analysis
    t0 = time.perf_counter()
    results = engine.analyze_batch(queries)
    t_elapsed = time.perf_counter() - t0

    is_blocked = np.array([1 if r.is_blocked else 0 for r in results])
    hybrid_positive = np.array([1 if r.decision in [Decision.BLOCK, Decision.REVIEW] else 0 for r in results])
    ml_preds = np.array([1 if r.ml_result.malicious_probability >= r.ml_result.operating_threshold else 0 for r in results])
    rule_preds = np.array([1 if r.rule_result.match_count > 0 else 0 for r in results])
    scores = np.array([r.hybrid_risk_score for r in results])
    decisions = [r.decision.value for r in results]

    m_ml = compute_metrics(ml_preds, y_true)
    m_rule = compute_metrics(rule_preds, y_true)
    m_block = compute_metrics(is_blocked, y_true)
    m_hybrid = compute_metrics(hybrid_positive, y_true)

    decision_dist = dict(Counter(decisions))

    # Identify disagreements: ML pred != Rule pred
    disagreements = []
    for idx, (r, ml_p, ru_p, yt) in enumerate(zip(results, ml_preds, rule_preds, y_true)):
        if ml_p != ru_p:
            disagreements.append({
                "index": idx,
                "raw_query": queries[idx][:120],
                "ground_truth": int(yt),
                "ml_prob": round(r.ml_result.malicious_probability, 4),
                "ml_pred": int(ml_p),
                "rule_match_count": r.rule_result.match_count,
                "matched_rules": r.rule_result.matched_rule_ids,
                "hybrid_score": round(r.hybrid_risk_score, 2),
                "decision": r.decision.value,
            })

    return {
        "split": split,
        "sample_count": len(queries),
        "elapsed_seconds": t_elapsed,
        "metrics_ml": m_ml,
        "metrics_rule": m_rule,
        "metrics_hybrid_block": m_block,
        "metrics_hybrid_positive": m_hybrid,
        "decision_distribution": decision_dist,
        "disagreements": disagreements,
        "scores": scores,
    }


def evaluate_dataset_d(engine: HybridDetectionEngine) -> Dict[str, Any]:
    """Evaluate hybrid engine on Dataset D diagnostic sample (54,792 samples)."""
    proc_d = default_config.dataset_d_processed_dir
    d_path = os.path.join(proc_d, "metadata_superviz25_sample.parquet")
    X_d_path = os.path.join(proc_d, "X_superviz25_sample.npz")

    df = pd.read_parquet(d_path)
    total_samples = len(df)
    queries = df["raw_query"].tolist()

    print(f"\nEvaluating Dataset D Diagnostic ({total_samples} samples)...")

    # 1. Compute ML predictions using precomputed feature matrix for efficiency and exactness
    if os.path.exists(X_d_path) and hasattr(engine.ml_adapter._model, "predict_proba"):
        print("  Computing ML probabilities using precomputed sparse feature matrix X_d...")
        X_d = sp.load_npz(X_d_path)
        proba_d = engine.ml_adapter._model.predict_proba(X_d)[:, 1]
    else:
        print("  Computing ML probabilities via ML adapter transform...")
        ml_res_list = engine.ml_adapter.predict_batch(queries)
        proba_d = np.array([r.malicious_probability for r in ml_res_list])

    # 2. Evaluate Rule Engine on raw queries
    print("  Evaluating deterministic rules on raw queries...")
    t0 = time.perf_counter()
    rule_results = engine.rule_adapter.evaluate_batch(queries)
    t_elapsed = time.perf_counter() - t0

    # 3. Combine into Hybrid decisions
    both_count = 0
    ml_only_count = 0
    rule_only_count = 0
    neither_count = 0
    hybrid_detected = 0

    decisions = []
    hybrid_results = []

    for i in range(total_samples):
        p_val = float(proba_d[i])
        ml_flag = p_val >= engine.ml_adapter.operating_threshold
        r_res = rule_results[i]
        rule_flag = r_res.match_count > 0

        if ml_flag and rule_flag:
            both_count += 1
        elif ml_flag and not rule_flag:
            ml_only_count += 1
        elif not ml_flag and rule_flag:
            rule_only_count += 1
        else:
            neither_count += 1

        # Synthesize ML result object
        ml_res = MLDetectionResult(
            model_id=engine.ml_adapter.MODEL_ID,
            model_version=engine.ml_adapter.MODEL_VERSION,
            malicious_probability=p_val,
            predicted_class=1 if ml_flag else 0,
            operating_threshold=engine.ml_adapter.operating_threshold,
            status=ComponentStatus.AVAILABLE,
        )

        ev = engine.evidence_merger.merge(ml_res, r_res)
        risk_score = engine.risk_scorer.calculate_score(ml_res, r_res, ev)
        dec, expl, is_blk, warns = engine.decision_engine.evaluate_decision(
            risk_score, ml_res, r_res, ev
        )

        decisions.append(dec.value)
        if is_blk or dec in [Decision.BLOCK, Decision.REVIEW]:
            hybrid_detected += 1

    # Sanity check: sum must equal total
    assert both_count + ml_only_count + rule_only_count + neither_count == total_samples

    total_ml_detected = both_count + ml_only_count
    total_rule_detected = both_count + rule_only_count

    ml_recall = total_ml_detected / total_samples
    rule_recall = total_rule_detected / total_samples
    hybrid_recall = hybrid_detected / total_samples
    union_recall = (both_count + ml_only_count + rule_only_count) / total_samples

    # Attack family breakdown
    technique_breakdown = {}
    tech_col = "attack_technique" if "attack_technique" in df.columns else ("technique" if "technique" in df.columns else None)
    if tech_col:
        for tech in df[tech_col].dropna().unique():
            idx_sub = df.index[df[tech_col] == tech].tolist()
            sub_total = len(idx_sub)
            sub_ml = sum(1 for idx in idx_sub if proba_d[idx] >= 0.21)
            sub_rule = sum(1 for idx in idx_sub if rule_results[idx].match_count > 0)
            sub_hyb = sum(1 for idx in idx_sub if decisions[idx] in ["BLOCK", "REVIEW"])
            technique_breakdown[str(tech)] = {
                "count": sub_total,
                "ml_detected": sub_ml,
                "ml_recall": sub_ml / sub_total if sub_total > 0 else 0.0,
                "rule_detected": sub_rule,
                "rule_recall": sub_rule / sub_total if sub_total > 0 else 0.0,
                "hybrid_detected": sub_hyb,
                "hybrid_recall": sub_hyb / sub_total if sub_total > 0 else 0.0,
            }

    # Tamper method breakdown (top 10)
    tamper_breakdown = {}
    if "tamper_method" in df.columns:
        top_tampers = df["tamper_method"].value_counts().head(10).index.tolist()
        for tamp in top_tampers:
            idx_sub = df.index[df["tamper_method"] == tamp].tolist()
            sub_total = len(idx_sub)
            sub_ml = sum(1 for idx in idx_sub if proba_d[idx] >= 0.21)
            sub_rule = sum(1 for idx in idx_sub if rule_results[idx].match_count > 0)
            sub_hyb = sum(1 for idx in idx_sub if decisions[idx] in ["BLOCK", "REVIEW"])
            tamper_breakdown[str(tamp)] = {
                "count": sub_total,
                "ml_detected": sub_ml,
                "ml_recall": sub_ml / sub_total if sub_total > 0 else 0.0,
                "rule_detected": sub_rule,
                "rule_recall": sub_rule / sub_total if sub_total > 0 else 0.0,
                "hybrid_detected": sub_hyb,
                "hybrid_recall": sub_hyb / sub_total if sub_total > 0 else 0.0,
            }

    return {
        "total_samples": total_samples,
        "elapsed_seconds": t_elapsed,
        "four_way_overlap": {
            "both": both_count,
            "ml_only": ml_only_count,
            "rule_only": rule_only_count,
            "neither": neither_count,
            "sum_check": both_count + ml_only_count + rule_only_count + neither_count,
        },
        "detections": {
            "ml_total": total_ml_detected,
            "ml_recall": ml_recall,
            "rule_total": total_rule_detected,
            "rule_recall": rule_recall,
            "hybrid_total": hybrid_detected,
            "hybrid_recall": hybrid_recall,
            "union_recall": union_recall,
            "incremental_gain_rules_over_ml": rule_only_count,
            "incremental_gain_ml_over_rules": ml_only_count,
        },
        "decision_distribution": dict(Counter(decisions)),
        "technique_breakdown": technique_breakdown,
        "tamper_breakdown": tamper_breakdown,
    }


def run_latency_benchmarks(engine: HybridDetectionEngine) -> Dict[str, Any]:
    """Perform precise single-query and batch latency/throughput benchmarking."""
    print("\nRunning Latency & Throughput Benchmarking...")

    bench_queries = [
        "SELECT id, username, email FROM users WHERE status = 'active';",
        "SELECT * FROM products WHERE price < 50.00 AND category = 'books';",
        "SELECT * FROM users WHERE username = 'admin' OR 1=1 --",
        "1' UNION SELECT null, username, password FROM users --",
        "SELECT c.name, count(o.id) FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.name;",
    ]

    # 1. Warm-up
    for q in bench_queries * 5:
        _ = engine.analyze(q)

    # 2. Single-query component & hybrid latency
    ml_times = []
    rule_times = []
    hybrid_times = []

    iterations = 200
    for _ in range(iterations):
        for q in bench_queries:
            t0 = time.perf_counter()
            res = engine.analyze(q)
            t_total = (time.perf_counter() - t0) * 1000.0

            hybrid_times.append(t_total)
            ml_times.append(res.ml_result.inference_time_ms)
            rule_times.append(res.rule_result.execution_time_ms)

    def stats(arr: List[float]) -> Dict[str, float]:
        np_arr = np.array(arr)
        return {
            "mean_ms": float(np.mean(np_arr)),
            "p50_ms": float(np.percentile(np_arr, 50)),
            "p95_ms": float(np.percentile(np_arr, 95)),
            "p99_ms": float(np.percentile(np_arr, 99)),
            "min_ms": float(np.min(np_arr)),
            "max_ms": float(np.max(np_arr)),
        }

    # 3. Batch throughput benchmarks
    batch_sizes = [10, 50, 100, 500]
    batch_results = {}

    for bs in batch_sizes:
        # Construct synthetic batch
        batch = [bench_queries[i % len(bench_queries)] for i in range(bs)]
        
        # Warmup
        _ = engine.analyze_batch(batch)

        # Measure 10 repetitions
        reps = 10
        t0 = time.perf_counter()
        for _ in range(reps):
            _ = engine.analyze_batch(batch)
        total_sec = time.perf_counter() - t0

        total_queries = bs * reps
        # Exact QPS calculation: number_of_queries / elapsed_seconds
        qps = total_queries / total_sec
        avg_batch_duration_ms = (total_sec / reps) * 1000.0
        avg_query_latency_ms = avg_batch_duration_ms / bs

        batch_results[f"batch_{bs}"] = {
            "batch_size": bs,
            "repetitions": reps,
            "total_queries": total_queries,
            "total_elapsed_sec": total_sec,
            "avg_batch_duration_ms": avg_batch_duration_ms,
            "avg_query_latency_ms": avg_query_latency_ms,
            "qps": qps,
        }

    return {
        "iterations": iterations * len(bench_queries),
        "single_query_stats": {
            "ml_only": stats(ml_times),
            "rule_only": stats(rule_times),
            "hybrid_e2e": stats(hybrid_times),
        },
        "batch_benchmarks": batch_results,
    }


def main():
    engine = HybridDetectionEngine()

    print("=" * 70)
    print("SQLShield Phase 6: Comprehensive Hybrid Detection Engine Evaluation")
    print("=" * 70)

    # 1. Dataset A Validation
    val_results = evaluate_dataset_a(engine, split="val")

    # 2. Dataset A Held-out Test (LOCKED, evaluated strictly once)
    test_results = evaluate_dataset_a(engine, split="test")

    # 3. Dataset D Diagnostic Sample
    d_results = evaluate_dataset_d(engine)

    # 4. Latency Benchmarks
    perf_results = run_latency_benchmarks(engine)

    # Consolidate full report
    full_report = {
        "dataset_a_validation": val_results,
        "dataset_a_test": test_results,
        "dataset_d_diagnostic": d_results,
        "performance": perf_results,
    }

    # Save artifact
    out_path = os.path.join(default_config.artifacts_dir, "hybrid_evaluation_summary.json")
    # Convert numpy types
    def clean_obj(obj):
        if isinstance(obj, (np.integer, int)):
            return int(obj)
        elif isinstance(obj, (np.floating, float)):
            return float(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        elif isinstance(obj, dict):
            return {k: clean_obj(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [clean_obj(v) for v in obj]
        return obj

    with open(out_path, "w") as f:
        json.dump(clean_obj(full_report), f, indent=2)

    print(f"\n[OK] Evaluation complete. Results saved to: {out_path}")


if __name__ == "__main__":
    main()
