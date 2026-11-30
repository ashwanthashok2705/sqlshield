"""Configuration for SQLShield Explainable AI (SHAP) Module (Phase 7).

Defines background sampling parameters, paths, and attribution settings for interpreting
the Phase 4 Calibrated Linear SVM champion model via its uncalibrated ensemble linear
surrogate decision margin:
    f_bar(x) = w_bar.T @ x + b_bar

Important Explanation Semantics:
1. SHAP explains the uncalibrated ensemble linear decision margin: f_bar(x) = w_bar.T @ x + b_bar.
2. SHAP does not directly explain the calibrated malicious-class probability produced by
   CalibratedClassifierCV.predict_proba().
3. The background dataset determines the reference expected margin: phi_0 = E_bg[f_bar(x)].
4. Positive SHAP contributions increase the explained margin towards the malicious class.
5. Negative SHAP contributions decrease the explained margin towards the benign class.
6. SHAP values are not direct probability-point contributions.
7. The calibrated champion model remains solely responsible for the actual prediction and probability.
8. The observed Spearman correlation of 99.72% between decision margin and calibrated
   probability is an empirical rank-correlation result, not proof of exact mathematical equivalence.
9. The decision margin is an uncalibrated linear score, not a calibrated probability or logit.
10. All existing SHAP calculations, linear surrogate coefficients, and model behaviors are preserved.
"""

import os
from dataclasses import dataclass, field
from typing import Optional

from ml.src.config import default_config


@dataclass
class SHAPConfig:
    """Configuration hyperparameters and paths for SHAP explainability.

    The background dataset is used to compute the reference baseline base_value
    phi_0 = E_bg[f_bar(x)] over a stratified sample from the training partition.
    SHAP attributions explain deviations from this baseline in units of the
    uncalibrated linear decision margin f_bar(x), rather than probability points.
    """

    background_samples: int = 300
    random_state: int = 42
    top_k: int = 10
    model_version: str = "1.0.0"

    # Relative paths and directories
    explainability_dir: str = field(init=False)
    background_data_path: str = field(init=False)
    global_importance_path: str = field(init=False)
    summary_plot_path: str = field(init=False)
    model_path: str = field(init=False)
    pipeline_path: str = field(init=False)

    def __post_init__(self) -> None:
        self.explainability_dir = os.path.join(default_config.artifacts_dir, "explainability")
        self.background_data_path = os.path.join(
            self.explainability_dir, "background_sample.npz"
        )
        self.global_importance_path = os.path.join(
            self.explainability_dir, "global_importance.json"
        )
        self.summary_plot_path = os.path.join(
            self.explainability_dir, "shap_summary_plot.png"
        )
        self.model_path = os.path.join(
            default_config.artifacts_dir, "models", "champion_model.joblib"
        )
        self.pipeline_path = os.path.join(
            default_config.artifacts_preprocessing_dir, "fitted_pipeline.joblib"
        )
