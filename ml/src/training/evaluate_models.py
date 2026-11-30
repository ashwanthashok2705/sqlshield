"""SQLShield Model Evaluation and Performance Metrics Module.

Computes precision, recall, F1, PR-AUC, ROC-AUC, FPR, FNR, specificity,
confusion matrices, threshold optimization curves, and latency statistics.
"""

from dataclasses import dataclass, asdict
from typing import Dict, Any, List, Optional, Tuple, Union
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    roc_curve,
)


@dataclass
class EvaluationMetrics:
    """Encapsulates full classification and security evaluation metrics."""
    accuracy: float
    balanced_accuracy: float
    precision: float
    recall: float
    f1: float
    pr_auc: float
    roc_auc: float
    specificity: float
    fpr: float  # False Positive Rate: FP / (FP + TN)
    fnr: float  # False Negative Rate: FN / (FN + TP)
    tp: int
    fp: int
    tn: int
    fn: int
    threshold: float
    total_samples: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ModelEvaluator:
    """Comprehensive evaluation suite for SQLShield detection models."""

    @staticmethod
    def calculate_metrics(
        y_true: np.ndarray,
        y_proba: np.ndarray,
        threshold: float = 0.5,
    ) -> EvaluationMetrics:
        """Calculates full metrics at a specified decision threshold."""
        y_true = np.asarray(y_true, dtype=int)
        y_proba = np.asarray(y_proba, dtype=float)

        # Generate binary predictions at threshold
        y_pred = (y_proba >= threshold).astype(int)

        # Check if single class present (e.g. Dataset D diagnostic all-malicious)
        unique_classes = np.unique(y_true)
        has_both_classes = len(unique_classes) > 1

        acc = float(accuracy_score(y_true, y_pred))
        bal_acc = float(balanced_accuracy_score(y_true, y_pred)) if has_both_classes else acc
        prec = float(precision_score(y_true, y_pred, zero_division=0))
        rec = float(recall_score(y_true, y_pred, zero_division=0))
        f1 = float(f1_score(y_true, y_pred, zero_division=0))

        if has_both_classes:
            pr_auc = float(average_precision_score(y_true, y_proba))
            roc_auc = float(roc_auc_score(y_true, y_proba))
            tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
            spec = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
            fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
            fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
        else:
            # Single-class dataset (e.g. only malicious records)
            pr_auc = 1.0 if unique_classes[0] == 1 else 0.0
            roc_auc = 1.0
            if unique_classes[0] == 1:
                tp = int(np.sum(y_pred == 1))
                fn = int(np.sum(y_pred == 0))
                tn = 0
                fp = 0
                spec = 0.0
                fpr = 0.0
                fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
            else:
                tp = 0
                fn = 0
                tn = int(np.sum(y_pred == 0))
                fp = int(np.sum(y_pred == 1))
                spec = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
                fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
                fnr = 0.0

        return EvaluationMetrics(
            accuracy=acc,
            balanced_accuracy=bal_acc,
            precision=prec,
            recall=rec,
            f1=f1,
            pr_auc=pr_auc,
            roc_auc=roc_auc,
            specificity=spec,
            fpr=fpr,
            fnr=fnr,
            tp=int(tp),
            fp=int(fp),
            tn=int(tn),
            fn=int(fn),
            threshold=float(threshold),
            total_samples=len(y_true),
        )

    @classmethod
    def evaluate_threshold_grid(
        cls,
        y_true: np.ndarray,
        y_proba: np.ndarray,
        thresholds: Optional[List[float]] = None,
    ) -> pd.DataFrame:
        """Evaluates metrics across a grid of candidate decision thresholds."""
        if thresholds is None:
            thresholds = [round(t, 4) for t in np.linspace(0.05, 0.95, 91)]

        records = []
        for t in thresholds:
            m = cls.calculate_metrics(y_true, y_proba, threshold=t)
            records.append({
                "threshold": m.threshold,
                "precision": m.precision,
                "recall": m.recall,
                "f1": m.f1,
                "fpr": m.fpr,
                "fnr": m.fnr,
                "specificity": m.specificity,
                "balanced_accuracy": m.balanced_accuracy,
                "tp": m.tp,
                "fp": m.fp,
                "tn": m.tn,
                "fn": m.fn,
            })
        return pd.DataFrame(records)

    @classmethod
    def find_optimal_threshold(
        cls,
        y_true: np.ndarray,
        y_proba: np.ndarray,
        max_fpr: float = 0.005,  # Target: False Positive Rate <= 0.5%
        min_recall: float = 0.90,
    ) -> Tuple[float, EvaluationMetrics]:
        """Finds operating threshold on validation data targeting FPR <= max_fpr while maximizing F1."""
        grid_df = cls.evaluate_threshold_grid(y_true, y_proba)

        # Filter thresholds satisfying FPR target
        compliant = grid_df[grid_df["fpr"] <= max_fpr]

        if not compliant.empty:
            # Pick highest F1 among compliant
            best_row = compliant.sort_values(by=["f1", "recall"], ascending=False).iloc[0]
            best_thresh = float(best_row["threshold"])
        else:
            # If target cannot be strictly met, pick threshold minimizing FPR + (1-F1)
            grid_df["loss"] = grid_df["fpr"] * 2.0 + (1.0 - grid_df["f1"])
            best_row = grid_df.sort_values(by="loss").iloc[0]
            best_thresh = float(best_row["threshold"])

        best_metrics = cls.calculate_metrics(y_true, y_proba, threshold=best_thresh)
        return best_thresh, best_metrics
