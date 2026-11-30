"""Training and Validation Script for SQLShield Isolation Forest (Phase 7).

Fits Isolation Forest strictly on the 52 engineered features from Dataset A training
partition without labels. Validates contamination on the validation partition,
evaluates metrics on validation and test partitions, and serializes artifacts.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.abspath("."))

import joblib
import numpy as np
import scipy.sparse
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)

from ml.src.anomaly.anomaly_config import AnomalyConfig
from ml.src.anomaly.isolation_forest_detector import IsolationForestDetector
from ml.src.config import default_config


def run_training_and_evaluation() -> None:
    print("=" * 80)
    print("SQLShield Phase 7: Training Isolation Forest Anomaly Detector")
    print("=" * 80)

    config = AnomalyConfig()
    os.makedirs(config.anomaly_dir, exist_ok=True)

    # 1. Load Data Partitions
    data_dir = os.path.join(default_config.processed_dir, "dataset_a")
    print(f"Loading data from: {data_dir}")

    X_train_sparse = scipy.sparse.load_npz(os.path.join(data_dir, "X_train.npz"))
    X_val_sparse = scipy.sparse.load_npz(os.path.join(data_dir, "X_val.npz"))
    X_test_sparse = scipy.sparse.load_npz(os.path.join(data_dir, "X_test.npz"))

    y_train = np.load(os.path.join(data_dir, "y_train.npy"))
    y_val = np.load(os.path.join(data_dir, "y_val.npy"))
    y_test = np.load(os.path.join(data_dir, "y_test.npy"))

    # Extract strictly the 52 engineered features (last 52 columns)
    X_train_52 = X_train_sparse[:, -52:].toarray()
    X_val_52 = X_val_sparse[:, -52:].toarray()
    X_test_52 = X_test_sparse[:, -52:].toarray()

    print(f"X_train (52 features) shape: {X_train_52.shape}")
    print(f"X_val   (52 features) shape: {X_val_52.shape}")
    print(f"X_test  (52 features) shape: {X_test_52.shape}")
    print(f"Notice: y_train is NOT passed to Isolation Forest fit.")

    # Load feature names from pipeline
    pipeline = joblib.load(
        os.path.join(default_config.artifacts_preprocessing_dir, "fitted_pipeline.joblib")
    )
    feature_names = pipeline.feature_names_[-52:]

    # 2. Fit Isolation Forest Detector
    detector = IsolationForestDetector(config=config)
    t0 = time.perf_counter()
    detector.fit(X_train_52, feature_names=feature_names)
    fit_duration = time.perf_counter() - t0
    print(f"Isolation Forest fitted in {fit_duration:.2f} seconds.")
    print(f"Configured threshold (s*): {detector.threshold_:.6f}")

    # 3. Save Model Artifacts
    detector.save()
    print(f"Saved model to: {config.model_path}")
    print(f"Saved metadata to: {config.metadata_path}")

    # 4. Evaluation Function
    def evaluate_partition(name: str, X_feat: np.ndarray, y_true: np.ndarray) -> dict:
        t_start = time.perf_counter()
        raw_scores = detector.model.decision_function(X_feat)
        paper_scores = -detector.model.score_samples(X_feat)
        eval_time_ms = (time.perf_counter() - t_start) * 1000.0
        per_query_ms = eval_time_ms / len(y_true)

        preds = (raw_scores < 0.0).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, preds).ravel()
        prec, rec, f1, _ = precision_recall_fscore_support(
            y_true, preds, average="binary", zero_division=0
        )
        spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
        fpr = fp / (tn + fp) if (tn + fp) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
        bal_acc = balanced_accuracy_score(y_true, preds)
        roc_auc = roc_auc_score(y_true, paper_scores)
        pr_auc = average_precision_score(y_true, paper_scores)

        metrics = {
            "partition": name,
            "sample_count": int(len(y_true)),
            "benign_count": int(np.sum(y_true == 0)),
            "malicious_count": int(np.sum(y_true == 1)),
            "true_negatives": int(tn),
            "false_positives": int(fp),
            "false_negatives": int(fn),
            "true_positives": int(tp),
            "precision": float(prec),
            "recall": float(rec),
            "f1_score": float(f1),
            "specificity": float(spec),
            "false_positive_rate": float(fpr),
            "false_negative_rate": float(fnr),
            "balanced_accuracy": float(bal_acc),
            "roc_auc": float(roc_auc),
            "pr_auc": float(pr_auc),
            "total_eval_time_ms": float(eval_time_ms),
            "latency_ms_per_query": float(per_query_ms),
            "qps": float(len(y_true) / (eval_time_ms / 1000.0)),
        }
        return metrics

    # 5. Evaluate Validation and Test Partitions
    val_metrics = evaluate_partition("Validation Set", X_val_52, y_val)
    test_metrics = evaluate_partition("Held-out Test Set", X_test_52, y_test)

    print("\n" + "=" * 80)
    print("EVALUATION RESULTS:")
    print("=" * 80)
    for m in [val_metrics, test_metrics]:
        print(f"\n--- {m['partition']} (N={m['sample_count']}) ---")
        print(f"Confusion Matrix: TN={m['true_negatives']}, FP={m['false_positives']}, FN={m['false_negatives']}, TP={m['true_positives']}")
        print(f"Precision:         {m['precision']:.4f}")
        print(f"Recall:            {m['recall']:.4f}")
        print(f"F1-Score:          {m['f1_score']:.4f}")
        print(f"Specificity:       {m['specificity']:.4f}")
        print(f"False Pos. Rate:   {m['false_positive_rate']:.4f}")
        print(f"False Neg. Rate:   {m['false_negative_rate']:.4f}")
        print(f"Balanced Accuracy: {m['balanced_accuracy']:.4f}")
        print(f"ROC-AUC:           {m['roc_auc']:.4f}")
        print(f"PR-AUC:            {m['pr_auc']:.4f}")
        print(f"Latency:           {m['latency_ms_per_query']:.4f} ms/query ({m['qps']:.1f} QPS)")

    # Save evaluation metrics
    results_path = os.path.join(config.anomaly_dir, "anomaly_evaluation_metrics.json")
    with open(results_path, "w", encoding="utf-8") as f:
        json.dump({"validation": val_metrics, "test": test_metrics}, f, indent=2)
    print(f"\nSaved evaluation metrics to: {results_path}")


if __name__ == "__main__":
    run_training_and_evaluation()
