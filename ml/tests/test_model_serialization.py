"""Unit tests for SQLShield Model Serialization & Artifacts."""

import os
import json
import joblib
import pytest
import numpy as np
import scipy.sparse as sp

from ml.src.config import default_config
from ml.src.training.train_linear_svm import LinearSVMTrainer


def test_model_serialization_consistency(tmp_path):
    """Verifies that serialized model produces identical predictions after reloading."""
    X = sp.csr_matrix(np.array([[0.5, 1.2, 0.0], [0.0, 0.0, 2.5], [1.1, 0.3, 0.8]]))
    y = np.array([1, 0, 1])

    trainer = LinearSVMTrainer(C=1.0, calibrate=False)
    trainer.fit(X, y)

    proba_before = trainer.predict_proba(X)
    preds_before = trainer.predict(X, threshold=0.5)

    # Save to disk
    save_path = os.path.join(tmp_path, "test_model.joblib")
    joblib.dump(trainer.model, save_path)

    # Reload
    loaded_model = joblib.load(save_path)
    df = loaded_model.decision_function(X)
    proba_after = 1.0 / (1.0 + np.exp(-df))
    preds_after = (proba_after >= 0.5).astype(int)

    np.testing.assert_allclose(proba_before, proba_after, rtol=1e-5)
    np.testing.assert_array_equal(preds_before, preds_after)


def test_champion_model_artifacts_structure():
    """Verifies champion model artifact files if generated."""
    models_dir = os.path.join(default_config.artifacts_dir, "models")
    meta_path = os.path.join(models_dir, "champion_model_metadata.json")

    if os.path.exists(meta_path):
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        assert "champion_model_name" in meta
        assert "algorithm" in meta
        assert "optimal_threshold" in meta
        assert "held_out_test_metrics" in meta
        assert "latency_benchmark" in meta
        assert "validation_metrics" in meta
