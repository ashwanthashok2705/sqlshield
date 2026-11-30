"""SQLShield Model Training & Evaluation Package.

Provides modular trainers, evaluators, calibrators, and latency benchmarkers
for Logistic Regression, Linear SVM, Random Forest, and XGBoost models.
"""

from typing import Dict, Any, Tuple
import numpy as np
import scipy.sparse as sp

from ml.src.training.train_logistic_regression import LogisticRegressionTrainer
from ml.src.training.train_linear_svm import LinearSVMTrainer
from ml.src.training.train_random_forest import RandomForestTrainer
from ml.src.training.train_xgboost import XGBoostTrainer
from ml.src.training.evaluate_models import ModelEvaluator, EvaluationMetrics
from ml.src.training.benchmark_latency import LatencyBenchmarker

__all__ = [
    "LogisticRegressionTrainer",
    "LinearSVMTrainer",
    "RandomForestTrainer",
    "XGBoostTrainer",
    "ModelEvaluator",
    "EvaluationMetrics",
    "LatencyBenchmarker",
]
