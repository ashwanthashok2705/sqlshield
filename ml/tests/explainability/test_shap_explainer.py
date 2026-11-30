"""Unit and Integration Tests for SQLShield SHAP Explainability (Phase 7)."""

import numpy as np
import pytest

from ml.src.explainability.explanation_result import QueryExplanationResult
from ml.src.explainability.shap_config import SHAPConfig
from ml.src.explainability.shap_explainer import SQLShieldSHAPExplainer
from ml.src.hybrid.risk_result import ComponentStatus


def test_shap_explainer_initialization_and_availability():
    """Verify SHAP explainer initializes successfully from champion model artifacts."""
    explainer = SQLShieldSHAPExplainer()
    assert explainer.is_available is True
    assert explainer.linear_surrogate is not None
    assert explainer.explainer is not None
    assert len(explainer.feature_names) == 15052
    assert explainer.background_sample is not None
    assert explainer.background_sample.shape[1] == 15052


def test_shap_single_query_explanation_and_additivity():
    """Verify single query attribution, feature ordering, and exact mathematical additivity."""
    explainer = SQLShieldSHAPExplainer()

    # 1. Obvious Attack Query
    attack_query = "' UNION SELECT null, username, password FROM administrators --"
    res_attack = explainer.explain_query(attack_query, top_k=5)

    assert isinstance(res_attack, QueryExplanationResult)
    assert res_attack.status == ComponentStatus.AVAILABLE
    assert res_attack.predicted_class == 1
    assert res_attack.malicious_probability >= 0.21
    assert len(res_attack.top_positive_features) > 0
    assert len(res_attack.top_negative_features) > 0

    # Strict additivity test: |sum(phi_i) + phi_0 - f(x)| < 1e-4
    assert res_attack.additivity_delta < 1e-4
    assert len(res_attack.human_readable_explanation) > 0

    # 2. Benign Query
    benign_query = "SELECT order_id, total FROM orders WHERE customer_id = 100;"
    res_benign = explainer.explain_query(benign_query, top_k=5)

    assert isinstance(res_benign, QueryExplanationResult)
    assert res_benign.status == ComponentStatus.AVAILABLE
    assert res_benign.predicted_class == 0
    assert res_benign.malicious_probability < 0.21
    assert res_benign.additivity_delta < 1e-4


def test_shap_prediction_invariance():
    """Verify that calling explain_query does not modify model parameters or predictions."""
    explainer = SQLShieldSHAPExplainer()
    test_query = "SELECT * FROM users WHERE id = 1 OR 1=1 --"

    # Pre-explanation prediction probability
    x_vec = explainer.pipeline.transform([test_query])
    prob_before = float(explainer.calibrated_model.predict_proba(x_vec)[0, 1])

    # Run explanation
    explanation = explainer.explain_query(test_query)

    # Post-explanation prediction probability
    prob_after = float(explainer.calibrated_model.predict_proba(x_vec)[0, 1])

    assert abs(prob_before - prob_after) < 1e-12
    assert abs(explanation.malicious_probability - prob_before) < 1e-6


def test_shap_batch_explanation_consistency():
    """Verify batch explanations produce results matching sequential individual calls."""
    explainer = SQLShieldSHAPExplainer()
    queries = [
        "SELECT 1;",
        "admin' --",
        "SELECT email FROM users WHERE active = 1;",
    ]

    batch_res = explainer.explain_batch(queries, top_k=3)
    assert len(batch_res) == 3

    for q, b_exp in zip(queries, batch_res):
        s_exp = explainer.explain_query(q, top_k=3)
        assert b_exp.predicted_class == s_exp.predicted_class
        assert abs(b_exp.malicious_probability - s_exp.malicious_probability) < 1e-6
        assert abs(b_exp.decision_margin - s_exp.decision_margin) < 1e-6
        assert b_exp.additivity_delta < 1e-4


def test_shap_edge_cases_and_error_handling():
    """Verify resilience against empty, None inputs and missing artifacts."""
    explainer = SQLShieldSHAPExplainer()

    res_none = explainer.explain_query(None)
    assert res_none.status == ComponentStatus.AVAILABLE
    assert res_none.predicted_class == 0

    res_empty = explainer.explain_query("")
    assert res_empty.status == ComponentStatus.AVAILABLE

    # Test degraded mode when model artifact path is invalid
    cfg = SHAPConfig()
    cfg.model_path = "C:/invalid/path/nonexistent.joblib"
    broken_explainer = SQLShieldSHAPExplainer(config=cfg)

    assert broken_explainer.is_available is False
    res_broken = broken_explainer.explain_query("SELECT 1;")
    assert res_broken.status in [ComponentStatus.DEGRADED, ComponentStatus.ERROR]
    assert res_broken.error_message is not None
