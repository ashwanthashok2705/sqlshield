"""Unit tests for SQLShield Model Training & Sparse Compatibility."""

import pytest
import numpy as np
import scipy.sparse as sp

from ml.src.training.train_logistic_regression import LogisticRegressionTrainer
from ml.src.training.train_linear_svm import LinearSVMTrainer
from ml.src.training.train_random_forest import RandomForestTrainer
from ml.src.training.train_xgboost import XGBoostTrainer


@pytest.fixture
def synthetic_sparse_data():
    """Generates synthetic high-dimensional sparse dataset for quick unit testing."""
    np.random.seed(42)
    n_samples = 100
    n_features = 500
    density = 0.02
    X = sp.random(n_samples, n_features, density=density, format="csr", dtype=np.float32)
    y = np.random.choice([0, 1], size=n_samples, p=[0.4, 0.6])
    groups = np.random.choice(range(10), size=n_samples)
    return X, y, groups


def test_logistic_regression_fit_predict(synthetic_sparse_data):
    """Verifies Logistic Regression training and probability output on sparse CSR."""
    X, y, _ = synthetic_sparse_data
    trainer = LogisticRegressionTrainer(C=1.0, max_iter=100)
    trainer.fit(X, y)

    proba = trainer.predict_proba(X)
    assert proba.shape == (X.shape[0],)
    assert np.all((proba >= 0.0) & (proba <= 1.0))

    preds = trainer.predict(X, threshold=0.5)
    assert set(np.unique(preds)).issubset({0, 1})
    assert trainer.training_time_sec > 0.0


def test_linear_svm_calibrated_fit(synthetic_sparse_data):
    """Verifies Linear SVM calibrated with group-aware cross-validation."""
    X, y, groups = synthetic_sparse_data
    trainer = LinearSVMTrainer(C=1.0, calibrate=True, calibration_cv_splits=3)
    trainer.fit(X, y, groups=groups)

    proba = trainer.predict_proba(X)
    assert proba.shape == (X.shape[0],)
    assert np.all((proba >= 0.0) & (proba <= 1.0))

    preds = trainer.predict(X, threshold=0.5)
    assert set(np.unique(preds)).issubset({0, 1})


def test_random_forest_sparse_fit(synthetic_sparse_data):
    """Verifies Random Forest handles sparse CSR matrices."""
    X, y, _ = synthetic_sparse_data
    trainer = RandomForestTrainer(n_estimators=10, max_depth=5, n_jobs=1)
    trainer.fit(X, y)

    proba = trainer.predict_proba(X)
    assert proba.shape == (X.shape[0],)
    assert np.all((proba >= 0.0) & (proba <= 1.0))


def test_xgboost_sparse_fit(synthetic_sparse_data):
    """Verifies XGBoost handles sparse CSR matrices."""
    X, y, _ = synthetic_sparse_data
    trainer = XGBoostTrainer(n_estimators=10, max_depth=3, n_jobs=1)
    trainer.fit(X, y)

    proba = trainer.predict_proba(X)
    assert proba.shape == (X.shape[0],)
    assert np.all((proba >= 0.0) & (proba <= 1.0))
