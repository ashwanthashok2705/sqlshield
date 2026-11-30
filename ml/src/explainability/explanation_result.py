"""Result contracts and structures for SHAP Explainability (Phase 7).

Provides formal dataclasses for individual feature attributions, query explanation results,
and global feature importance summaries.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ComponentStatus(str, Enum):
    """Operating status of an individual detection component."""
    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    DEGRADED = "DEGRADED"
    ERROR = "ERROR"



@dataclass(frozen=True)
class FeatureAttribution:
    """Individual feature contribution to a model prediction.

    SHAP Explanation Semantics:
    SHAP values phi_i(x) explain additive shifts in the uncalibrated ensemble linear
    decision margin:
        f_bar(x) = w_bar.T @ x + b_bar
    - Positive SHAP contributions increase the explained decision margin towards the malicious class.
    - Negative SHAP contributions decrease the explained decision margin towards the benign class.
    - SHAP values are NOT direct probability-point contributions; the calibrated champion model
      (CalibratedClassifierCV) remains solely responsible for the actual prediction and probability.

    Attributes:
        feature_name: Extracted column name (word n-gram, char n-gram, or structural feature).
        feature_value: Raw numerical or TF-IDF value of the feature for this query.
        shap_value: Shapley additive attribution value phi_i(x) on the linear decision margin.
        direction: 'push_malicious' if shap_value > 0 else 'push_benign'.
    """

    feature_name: str
    feature_value: float
    shap_value: float
    direction: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feature_name": self.feature_name,
            "feature_value": round(self.feature_value, 4),
            "shap_value": round(self.shap_value, 6),
            "direction": self.direction,
        }


@dataclass(frozen=True)
class QueryExplanationResult:
    """Complete explainability output for a single SQL query evaluation.

    SHAP Explanation Semantics:
    1. SHAP explains the uncalibrated ensemble linear decision margin:
           f_bar(x) = w_bar.T @ x + b_bar
    2. SHAP does NOT directly explain the calibrated malicious-class probability
       produced by CalibratedClassifierCV.predict_proba().
    3. The SHAP baseline (base_value, phi_0) is the expected value of the explained
       decision margin over the configured background dataset: E_bg[f_bar(x)].
    4. Positive SHAP contributions increase the explained decision margin towards the malicious class.
    5. Negative SHAP contributions decrease the explained decision margin towards the benign class.
    6. SHAP values are NOT direct probability-point contributions.
    7. The calibrated champion model remains responsible for the actual prediction and probability.
    8. The observed Spearman correlation of 99.72% between decision margin and calibrated
       probability is an empirical rank-correlation result, not proof of exact mathematical
       equivalence between the surrogate margin and calibrated ensemble probability.
    9. The decision margin is the uncalibrated ensemble linear score, not a calibrated probability or logit.

    Attributes:
        raw_query: The SQL query text being explained.
        predicted_class: 0 for Benign, 1 for Malicious (determined by calibrated champion model at tau=0.21).
        malicious_probability: Calibrated probability P(y=1|x) from Phase 4 champion model.
        decision_margin: Uncalibrated ensemble linear decision margin f_bar(x) = w_bar.T @ x + b_bar.
        base_value: Expected reference value phi_0 = E_bg[f_bar(x)] across background dataset.
        top_positive_features: Features with highest positive SHAP values (increasing margin towards malicious).
        top_negative_features: Features with lowest negative SHAP values (decreasing margin towards benign).
        human_readable_explanation: Textual narrative explaining classification rationale and margin drivers.
        additivity_delta: Numerical difference |sum(phi) + phi_0 - f_bar(x)| verifying exact additivity.
        inference_time_ms: Latency for feature extraction, attribution, and narration in ms.
        status: Operating status (AVAILABLE, UNAVAILABLE, DEGRADED, ERROR).
        error_message: Optional error message if explanation generation failed.
    """

    raw_query: str
    predicted_class: int
    malicious_probability: float
    decision_margin: float
    base_value: float
    top_positive_features: List[FeatureAttribution]
    top_negative_features: List[FeatureAttribution]
    human_readable_explanation: str
    additivity_delta: float = 0.0
    inference_time_ms: float = 0.0
    status: ComponentStatus = ComponentStatus.AVAILABLE
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "raw_query": self.raw_query,
            "predicted_class": self.predicted_class,
            "malicious_probability": round(self.malicious_probability, 6),
            "decision_margin": round(self.decision_margin, 6),
            "base_value": round(self.base_value, 6),
            "top_positive_features": [f.to_dict() for f in self.top_positive_features],
            "top_negative_features": [f.to_dict() for f in self.top_negative_features],
            "human_readable_explanation": self.human_readable_explanation,
            "additivity_delta": round(self.additivity_delta, 10),
            "inference_time_ms": round(self.inference_time_ms, 4),
            "status": self.status.value,
            "error_message": self.error_message,
        }


@dataclass(frozen=True)
class GlobalFeatureImportance:
    """Aggregated global SHAP feature importance across a reference sample.

    Explanation Semantics:
    Aggregated importances represent mean absolute attributions (mean |phi_j|) on the
    uncalibrated ensemble linear decision margin f_bar(x) = w_bar.T @ x + b_bar.
    They reflect structural and lexical influence on the uncalibrated linear margin,
    not direct probability percentage-point impacts.
    """

    sample_count: int
    base_value: float
    top_malicious_features: List[Dict[str, Any]]
    top_benign_features: List[Dict[str, Any]]
    top_overall_features: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "base_value": round(self.base_value, 6),
            "top_malicious_features": self.top_malicious_features,
            "top_benign_features": self.top_benign_features,
            "top_overall_features": self.top_overall_features,
        }
