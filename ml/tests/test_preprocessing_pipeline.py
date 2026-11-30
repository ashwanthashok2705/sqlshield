"""Unit tests for the full SQLShield Preprocessing Pipeline."""

import os
import pytest
import numpy as np
from scipy import sparse
from ml.src.preprocessing.preprocessing_pipeline import SQLShieldPreprocessingPipeline


@pytest.fixture
def sample_corpus():
    return [
        "SELECT * FROM users WHERE id = 1",
        "1' OR '1'='1' --",
        "admin' UNION SELECT 1, 2, 3 --",
        "INSERT INTO audit_logs VALUES (1, 'login')",
        "UPDATE accounts SET balance = 500 WHERE id = 2",
        "1' AND SLEEP(5) --",
        "search query for security products",
        "O'Connor user profile lookup",
        "1; DROP TABLE users; --",
        "SELECT email FROM customers WHERE status = 'active'",
    ]


def test_pipeline_fit_transform(sample_corpus):
    """Verifies that pipeline fits, transforms, and produces a sparse matrix."""
    pipeline = SQLShieldPreprocessingPipeline()
    X_sparse = pipeline.fit_transform(sample_corpus)

    assert sparse.issparse(X_sparse)
    assert X_sparse.format == "csr"
    assert X_sparse.shape[0] == len(sample_corpus)
    assert len(pipeline.feature_names_) == X_sparse.shape[1]
    assert pipeline.is_fitted is True


def test_process_single(sample_corpus):
    """Verifies single-query transformation for inference runtime."""
    pipeline = SQLShieldPreprocessingPipeline()
    pipeline.fit(sample_corpus)

    query = "admin' OR 1=1 #"
    feat_vec = pipeline.process_single(query)

    assert sparse.issparse(feat_vec)
    assert feat_vec.shape == (1, len(pipeline.feature_names_))
    assert feat_vec.nnz > 0


def test_pipeline_serialization(sample_corpus, tmp_path):
    """Verifies pipeline serialization and loading without refitting."""
    pipeline = SQLShieldPreprocessingPipeline()
    pipeline.fit(sample_corpus)

    save_dir = str(tmp_path / "artifacts")
    pipeline.save(destination_dir=save_dir)

    assert os.path.exists(os.path.join(save_dir, "fitted_pipeline.joblib"))
    assert os.path.exists(os.path.join(save_dir, "feature_metadata.json"))

    loaded_pipeline = SQLShieldPreprocessingPipeline.load(artifacts_dir=save_dir)
    assert loaded_pipeline.is_fitted is True

    test_input = ["1' UNION SELECT 1, 2--"]
    orig_output = pipeline.transform(test_input)
    loaded_output = loaded_pipeline.transform(test_input)

    # Outputs must match identically
    np.testing.assert_array_almost_equal(orig_output.toarray(), loaded_output.toarray())
