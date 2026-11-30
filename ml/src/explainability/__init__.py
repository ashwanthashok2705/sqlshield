"""SQLShield Explainable AI (SHAP) Module (Phase 7).

Provides local and global feature attribution for the Phase 4 Calibrated Linear SVM model.
"""

from ml.src.explainability.explanation_result import (
    FeatureAttribution,
    GlobalFeatureImportance,
    QueryExplanationResult,
)
from ml.src.explainability.shap_config import SHAPConfig
from ml.src.explainability.shap_explainer import SQLShieldSHAPExplainer

__all__ = [
    "FeatureAttribution",
    "GlobalFeatureImportance",
    "QueryExplanationResult",
    "SHAPConfig",
    "SQLShieldSHAPExplainer",
]
