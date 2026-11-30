"""Comprehensive Phase 4 Focused Verification Audit Script.

Performs:
1. Exact Label verification against Phase 3 data_split_report and split_summary.json.
2. Threshold investigation: compares baseline threshold 0.50 vs tuned threshold 0.21.
3. Empirical single-query latency and batch throughput benchmarking on champion model.
4. Dataset D diagnostic evaluation verification (54,792 samples, all-1s).
5. Group isolation, duplicate payload isolation, and feature leakage audit.
"""

import os
import sys
import json
import time
import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp

sys.path.insert(0, os.path.abspath("."))
from ml.src.config import default_config
from ml.src.training.benchmark_latency import LatencyBenchmarker
from ml.src.training.evaluate_models import ModelEvaluator

def run_comprehensive_audit():
    print("=" * 80)
    print("SQLSHIELD PHASE 4 FOCUSED VERIFICATION AUDIT")
    print("=" * 80)

    proc_a = default_config.dataset_a_processed_dir
    proc_d = default_config.dataset_d_processed_dir
    models_dir = os.path.join(default_config.artifacts_dir, "models")
    prep_dir = default_config.artifacts_preprocessing_dir

    # ---------------------------------------------------------
    # 1. Training Label Consistency Audit
    # ---------------------------------------------------------
    print("\n[Audit 1/5] Training, Validation & Test Label Consistency...")
    y_train = np.load(os.path.join(proc_a, "y_train.npy"))
    y_val = np.load(os.path.join(proc_a, "y_val.npy"))
    y_test = np.load(os.path.join(proc_a, "y_test.npy"))

    df_train = pd.read_parquet(os.path.join(proc_a, "train_metadata.parquet"))
    df_val = pd.read_parquet(os.path.join(proc_a, "val_metadata.parquet"))
    df_test = pd.read_parquet(os.path.join(proc_a, "test_metadata.parquet"))

    # Load split_summary.json
    with open(os.path.join(proc_a, "split_summary.json"), "r") as f:
        split_summary = json.load(f)

    train_mal = int(np.sum(y_train == 1))
    train_norm = int(np.sum(y_train == 0))
    val_mal = int(np.sum(y_val == 1))
    val_norm = int(np.sum(y_val == 0))
    test_mal = int(np.sum(y_test == 1))
    test_norm = int(np.sum(y_test == 0))

    print(f"  Training Set Array (y_train.npy):    Malicious={train_mal:,}, Normal={train_norm:,}, Total={len(y_train):,}")
    print(f"  Training Set Parquet (train_metadata): Malicious={(df_train['target']==1).sum():,}, Normal={(df_train['target']==0).sum():,}")
    print(f"  Phase 3 split_summary.json Train:     Malicious={split_summary['train_class_distribution']['malicious']:,}, Normal={split_summary['train_class_distribution']['normal']:,}")
    print(f"  Match y_train.npy with split_summary: {train_mal == split_summary['train_class_distribution']['malicious'] and train_norm == split_summary['train_class_distribution']['normal']}")

    print(f"\n  Validation Set (y_val.npy):           Malicious={val_mal:,}, Normal={val_norm:,}, Total={len(y_val):,}")
    print(f"  Phase 3 split_summary.json Val:       Malicious={split_summary['val_class_distribution']['malicious']:,}, Normal={split_summary['val_class_distribution']['normal']:,}")
    print(f"  Match y_val.npy with split_summary:   {val_mal == split_summary['val_class_distribution']['malicious'] and val_norm == split_summary['val_class_distribution']['normal']}")

    print(f"\n  Held-Out Test Set (y_test.npy):       Malicious={test_mal:,}, Normal={test_norm:,}, Total={len(y_test):,}")
    print(f"  Phase 3 split_summary.json Test:      Malicious={split_summary['test_class_distribution']['malicious']:,}, Normal={split_summary['test_class_distribution']['normal']:,}")
    print(f"  Match y_test.npy with split_summary:  {test_mal == split_summary['test_class_distribution']['malicious'] and test_norm == split_summary['test_class_distribution']['normal']}")

    # ---------------------------------------------------------
    # 2. Validation Threshold Consistency Audit
    # ---------------------------------------------------------
    print("\n[Audit 2/5] Validation Threshold Consistency & Discrepancy Analysis...")
    X_val = sp.load_npz(os.path.join(proc_a, "X_val.npz"))
    champion_path = os.path.join(models_dir, "champion_model.joblib")
    champion = joblib.load(champion_path)

    # Compute validation probabilities
    val_proba = champion.predict_proba(X_val)[:, 1]

    # Metrics at standard threshold 0.50
    m_val_05 = ModelEvaluator.calculate_metrics(y_val, val_proba, threshold=0.50)
    # Metrics at optimized threshold 0.21
    m_val_opt = ModelEvaluator.calculate_metrics(y_val, val_proba, threshold=0.21)

    print(f"  Champion Validation at Default Threshold (tau = 0.50):")
    print(f"    - Accuracy:  {m_val_05.accuracy*100:.2f}%")
    print(f"    - Precision: {m_val_05.precision*100:.2f}%")
    print(f"    - Recall:    {m_val_05.recall*100:.2f}%")
    print(f"    - F1-Score:  {m_val_05.f1*100:.2f}%")
    print(f"    - FPR:       {m_val_05.fpr*100:.4f}%")
    print(f"    - Confusion: TN={m_val_05.tn:,}, FP={m_val_05.fp:,}, FN={m_val_05.fn:,}, TP={m_val_05.tp:,}")

    print(f"\n  Champion Validation at Tuned Threshold (tau = 0.21):")
    print(f"    - Accuracy:  {m_val_opt.accuracy*100:.2f}%")
    print(f"    - Precision: {m_val_opt.precision*100:.2f}%")
    print(f"    - Recall:    {m_val_opt.recall*100:.2f}%")
    print(f"    - F1-Score:  {m_val_opt.f1*100:.2f}%")
    print(f"    - FPR:       {m_val_opt.fpr*100:.4f}%")
    print(f"    - Confusion: TN={m_val_opt.tn:,}, FP={m_val_opt.fp:,}, FN={m_val_opt.fn:,}, TP={m_val_opt.tp:,}")

    # Check held-out test evaluation at tau = 0.21
    X_test = sp.load_npz(os.path.join(proc_a, "X_test.npz"))
    test_proba = champion.predict_proba(X_test)[:, 1]
    m_test_opt = ModelEvaluator.calculate_metrics(y_test, test_proba, threshold=0.21)

    print(f"\n  Champion Held-Out Test at Locked Threshold (tau = 0.21):")
    print(f"    - Accuracy:  {m_test_opt.accuracy*100:.2f}%")
    print(f"    - Precision: {m_test_opt.precision*100:.2f}%")
    print(f"    - Recall:    {m_test_opt.recall*100:.2f}%")
    print(f"    - F1-Score:  {m_test_opt.f1*100:.2f}%")
    print(f"    - FPR:       {m_test_opt.fpr*100:.4f}% on benign test traffic")
    print(f"    - Confusion: TN={m_test_opt.tn:,}, FP={m_test_opt.fp:,}, FN={m_test_opt.fn:,}, TP={m_test_opt.tp:,}")

    # ---------------------------------------------------------
    # 3. Latency and Throughput Verification
    # ---------------------------------------------------------
    print("\n[Audit 3/5] Single-Query Latency & Empirical Batch Throughput Benchmarking...")
    # Single-query benchmark (uninstrumented)
    single_bench = LatencyBenchmarker.measure_single_query_latency(champion, X_val, num_warmup=50, num_iterations=200)
    print(f"  Single-Query Inference Latency (1 query per call, N=200 iterations):")
    print(f"    - Median P50: {single_bench['p50_ms']:.4f} ms")
    print(f"    - P90:        {single_bench['p90_ms']:.4f} ms")
    print(f"    - P95:        {single_bench['p95_ms']:.4f} ms")
    print(f"    - P99:        {single_bench['p99_ms']:.4f} ms")
    print(f"    - Mean:       {single_bench['mean_ms']:.4f} ms (std: {single_bench['std_ms']:.4f} ms)")

    # Batch throughput benchmark across batch sizes
    batch_bench = LatencyBenchmarker.measure_batch_throughput(
        champion, X_val, batch_sizes=[1, 10, 50, 100, 500, 1000]
    )
    print(f"\n  Empirical Batch Throughput (QPS) across Batch Sizes:")
    for b_key, b_info in batch_bench.items():
        print(f"    - Batch Size {b_info['batch_size']:4d}: Latency={b_info['latency_ms']:7.2f} ms | Throughput = {b_info['throughput_qps']:9.1f} queries/sec (QPS)")

    # ---------------------------------------------------------
    # 4. Dataset D Diagnostic Reporting Audit
    # ---------------------------------------------------------
    print("\n[Audit 4/5] Dataset D Diagnostic Evaluation Audit...")
    y_d = np.load(os.path.join(proc_d, "y_superviz25_sample.npy"))
    X_d = sp.load_npz(os.path.join(proc_d, "X_superviz25_sample.npz"))
    
    print(f"  Dataset D Sample Total Records: {len(y_d):,}")
    print(f"  Dataset D Class Breakdown:      Malicious (1)={np.sum(y_d==1):,}, Benign (0)={np.sum(y_d==0):,}")
    print(f"  Single-Class Dataset Check:     {'Only Malicious Present' if np.sum(y_d==0)==0 else 'Both Present'}")
    
    proba_d = champion.predict_proba(X_d)[:, 1]
    m_d = ModelEvaluator.calculate_metrics(y_d, proba_d, threshold=0.21)
    
    print(f"  Detection Recall / TPR:         {m_d.recall*100:.2f}% ({m_d.tp:,} caught out of {len(y_d):,})")
    print(f"  Undetected (False Negatives):   {m_d.fn:,} ({m_d.fn/len(y_d)*100:.2f}%)")
    print(f"  Specificity / FPR Note:         Cannot be computed on this diagnostic sample because Benign count is 0.")

    # ---------------------------------------------------------
    # 5. Leakage and Feature Integrity Audit
    # ---------------------------------------------------------
    print("\n[Audit 5/5] Group Isolation, Payload Duplicate, & Feature Leakage Audit...")
    # Group isolation
    train_groups = set(df_train["group_id"].unique())
    val_groups = set(df_val["group_id"].unique())
    test_groups = set(df_test["group_id"].unique())
    
    overlap_tv = train_groups.intersection(val_groups)
    overlap_tt = train_groups.intersection(test_groups)
    overlap_vt = val_groups.intersection(test_groups)
    
    print(f"  Group Count: Train={len(train_groups):,}, Val={len(val_groups):,}, Test={len(test_groups):,}")
    print(f"  Group Overlap (Train vs Val):  {len(overlap_tv)} (Target: 0)")
    print(f"  Group Overlap (Train vs Test): {len(overlap_tt)} (Target: 0)")
    print(f"  Group Overlap (Val vs Test):   {len(overlap_vt)} (Target: 0)")

    # Exact normalized query string intersection
    train_norm_set = set(df_train["normalized_query"].unique())
    val_norm_set = set(df_val["normalized_query"].unique())
    test_norm_set = set(df_test["normalized_query"].unique())
    
    dup_tv = train_norm_set.intersection(val_norm_set)
    dup_tt = train_norm_set.intersection(test_norm_set)
    dup_vt = val_norm_set.intersection(test_norm_set)
    
    print(f"\n  Normalized String Overlap (Train vs Val):  {len(dup_tv)} (Target: 0)")
    print(f"  Normalized String Overlap (Train vs Test): {len(dup_tt)} (Target: 0)")
    print(f"  Normalized String Overlap (Val vs Test):   {len(dup_vt)} (Target: 0)")

    # Feature leakage check: inspect feature_metadata.json
    feat_names_path = os.path.join(prep_dir, "feature_metadata.json")
    with open(feat_names_path, "r") as f:
        feat_meta = json.load(f)
    
    all_names = feat_meta["feature_names"]
    print(f"\n  Total Feature Names in Registry: {len(all_names):,}")
    leakage_candidates = [n for n in all_names if any(w in n.lower() for w in ["label", "target", "ground_truth"])]
    print(f"  Direct Label Leakage Candidate Features in Registry: {leakage_candidates}")

    # Confirm vectorizer vocabulary sizes
    word_vec = joblib.load(os.path.join(prep_dir, "word_tfidf_vectorizer.joblib"))
    char_vec = joblib.load(os.path.join(prep_dir, "char_tfidf_vectorizer.joblib"))
    print(f"  Word Vectorizer Vocabulary Size: {len(word_vec.vocabulary_):,}")
    print(f"  Char Vectorizer Vocabulary Size: {len(char_vec.vocabulary_):,}")
    print(f"  Total TF-IDF Features:           {len(word_vec.vocabulary_) + len(char_vec.vocabulary_):,}")
    print(f"  Domain Engineered Features:      52")
    print(f"  Total Matrix Features:           {len(word_vec.vocabulary_) + len(char_vec.vocabulary_) + 52:,}")

    print("\n" + "=" * 80)
    print("AUDIT EXECUTION COMPLETED")
    print("=" * 80)

if __name__ == "__main__":
    run_comprehensive_audit()
