"""Unit tests for SQLShield Model Evaluation & Metric Calculations."""

import pytest
import numpy as np
from ml.src.training.evaluate_models import ModelEvaluator, EvaluationMetrics


def test_metric_calculations_standard():
    """Verifies precision, recall, F1, FPR, and confusion matrix arithmetic."""
    # Synthetic: 4 TN, 1 FP, 1 FN, 4 TP (total 10)
    y_true = np.array([0, 0, 0, 0, 0, 1, 1, 1, 1, 1])
    y_proba = np.array([0.1, 0.2, 0.3, 0.4, 0.7, 0.3, 0.6, 0.8, 0.9, 0.95])

    m = ModelEvaluator.calculate_metrics(y_true, y_proba, threshold=0.5)

    assert m.tn == 4
    assert m.fp == 1
    assert m.fn == 1
    assert m.tp == 4
    assert m.total_samples == 10

    # Formulas check
    expected_prec = 4 / (4 + 1)  # 0.80
    expected_rec = 4 / (4 + 1)   # 0.80
    expected_fpr = 1 / (1 + 4)   # 0.20
    expected_fnr = 1 / (1 + 4)   # 0.20
    expected_spec = 4 / (4 + 1)  # 0.80

    assert round(m.precision, 4) == round(expected_prec, 4)
    assert round(m.recall, 4) == round(expected_rec, 4)
    assert round(m.fpr, 4) == round(expected_fpr, 4)
    assert round(m.fnr, 4) == round(expected_fnr, 4)
    assert round(m.specificity, 4) == round(expected_spec, 4)


def test_single_class_dataset_handling():
    """Verifies that single-class datasets (e.g. Dataset D diagnostic all-1s) evaluate safely."""
    y_true_all_mal = np.ones(50, dtype=int)
    y_proba = np.linspace(0.2, 0.9, 50)

    m = ModelEvaluator.calculate_metrics(y_true_all_mal, y_proba, threshold=0.5)
    assert m.total_samples == 50
    assert m.tp + m.fn == 50
    assert m.fp == 0
    assert not np.isnan(m.recall)


def test_threshold_grid_and_optimization():
    """Verifies threshold grid generation and optimal threshold finding."""
    y_true = np.array([0] * 50 + [1] * 50)
    # Good separation: benign in [0.0, 0.4], malicious in [0.6, 1.0]
    y_proba = np.concatenate([np.linspace(0.0, 0.35, 50), np.linspace(0.65, 0.99, 50)])

    grid_df = ModelEvaluator.evaluate_threshold_grid(y_true, y_proba)
    assert len(grid_df) > 10
    assert "threshold" in grid_df.columns
    assert "fpr" in grid_df.columns

    best_thresh, best_metrics = ModelEvaluator.find_optimal_threshold(
        y_true, y_proba, max_fpr=0.005
    )
    assert best_metrics.fpr <= 0.005
    assert best_metrics.f1 > 0.95
