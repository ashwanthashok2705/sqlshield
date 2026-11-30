"""SQLShield SHAP Explainer Engine (Phase 7).

Provides exact additive feature attributions for the Phase 4 Calibrated Linear SVM champion
model using SHAP LinearExplainer on the uncalibrated ensemble linear decision margin:
    f_bar(x) = w_bar.T @ x + b_bar

Explicit SHAP Explanation Semantics:
1. SHAP explains the uncalibrated ensemble linear decision margin:
       f_bar(x) = w_bar.T @ x + b_bar
2. SHAP does NOT directly explain the calibrated malicious-class probability produced by
   CalibratedClassifierCV.predict_proba().
3. The SHAP baseline (base_value, phi_0) is the expected value of the explained decision
   margin over the configured background dataset: E_bg[f_bar(x)].
4. Positive SHAP contributions increase the explained decision margin towards the malicious class.
5. Negative SHAP contributions decrease the explained decision margin towards the benign class.
6. SHAP values are NOT direct probability-point contributions.
7. The calibrated champion model remains responsible for the actual prediction and probability.
8. The observed Spearman correlation of 99.72% between decision margin and calibrated probability
   is an empirical rank-correlation result, not proof of exact mathematical equivalence between the
   surrogate margin and calibrated ensemble probability.
9. The decision margin is the uncalibrated ensemble linear score, not a calibrated probability or logit.
10. All existing SHAP calculations, linear surrogate coefficients, and model behaviors are preserved.
"""

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import scipy.sparse
import shap
from sklearn.svm import LinearSVC

from ml.src.config import default_config
from ml.src.explainability.explanation_result import (
    ComponentStatus,
    FeatureAttribution,
    GlobalFeatureImportance,
    QueryExplanationResult,
)
from ml.src.explainability.shap_config import SHAPConfig
from ml.src.preprocessing.preprocessing_pipeline import SQLShieldPreprocessingPipeline



class SQLShieldSHAPExplainer:
    """SHAP Explainer for SQLShield's supervised Linear SVM detection model.

    Computes mathematically exact Shapley values on the uncalibrated ensemble linear
    decision margin f_bar(x) = w_bar.T @ x + b_bar of the Calibrated Linear SVM champion
    model, providing query-level attributions, additivity verification, and human-readable
    security narratives.

    Explanation Semantics:
    - Target of Explanation: Uncalibrated ensemble linear decision margin f_bar(x) = w_bar.T @ x + b_bar.
    - Not Directly Explained: Calibrated probability P(y=1|x) from CalibratedClassifierCV.predict_proba().
    - Baseline (phi_0): Reference expectation E_bg[f_bar(x)] over the background dataset.
    - Directionality: Positive phi_j increases margin towards malicious; negative phi_j decreases margin towards benign.
    - Attribution Units: Uncalibrated margin units, not calibrated probability points.
    - Final Prediction: The calibrated champion model remains responsible for the actual prediction and probability.
    - Correlation Interpretation: The 99.72% Spearman correlation is an empirical rank correlation,
      not an algebraic equivalence between surrogate margin and calibrated probability.
    """

    MODEL_ID = "SHAP-LINEAR-EXPLAINER"

    def __init__(self, config: Optional[SHAPConfig] = None) -> None:
        self.config = config or SHAPConfig()
        self.pipeline: Optional[SQLShieldPreprocessingPipeline] = None
        self.calibrated_model: Any = None
        self.linear_surrogate: Optional[LinearSVC] = None
        self.explainer: Optional[shap.LinearExplainer] = None
        self.feature_names: List[str] = []
        self.background_sample: Optional[scipy.sparse.csr_matrix] = None

        self._is_available: bool = False
        self._init_error: Optional[str] = None

        self._load_and_initialize()

    def _load_and_initialize(self) -> None:
        """Safely load pipeline, champion model, and initialize SHAP LinearExplainer."""
        try:
            os.makedirs(self.config.explainability_dir, exist_ok=True)

            if not os.path.exists(self.config.model_path):
                self._is_available = False
                self._init_error = f"Model artifact not found at {self.config.model_path}"
                return

            if not os.path.exists(self.config.pipeline_path):
                self._is_available = False
                self._init_error = f"Pipeline artifact not found at {self.config.pipeline_path}"
                return

            # Load fitted pipeline and calibrated champion model
            self.calibrated_model = joblib.load(self.config.model_path)
            self.pipeline = joblib.load(self.config.pipeline_path)

            if hasattr(self.pipeline, "feature_names_"):
                self.feature_names = list(self.pipeline.feature_names_)

            # Build ensemble linear surrogate: average weights and intercepts across calibrated folds
            calibrated_estimators = getattr(self.calibrated_model, "calibrated_classifiers_", [])
            if not calibrated_estimators:
                raise ValueError("Calibrated model has no calibrated_classifiers_")

            avg_coef = np.mean(
                [c.estimator.coef_ for c in calibrated_estimators], axis=0
            ).astype(np.float64)
            avg_intercept = np.mean(
                [c.estimator.intercept_ for c in calibrated_estimators], axis=0
            ).astype(np.float64)

            self.linear_surrogate = LinearSVC()
            self.linear_surrogate.coef_ = avg_coef
            self.linear_surrogate.intercept_ = avg_intercept

            # Load or generate representative background sample from training partition
            self._load_or_create_background_sample()

            # Initialize SHAP LinearExplainer with independent background masker
            masker = shap.maskers.Independent(
                self.background_sample, max_samples=self.config.background_samples
            )
            self.explainer = shap.LinearExplainer(self.linear_surrogate, masker)

            self._is_available = True
            self._init_error = None
        except Exception as exc:
            self._is_available = False
            self._init_error = f"Failed to initialize SHAP explainer: {str(exc)}"

    def _load_or_create_background_sample(self) -> None:
        """Load cached background sample or sample from training partition strictly."""
        if os.path.exists(self.config.background_data_path):
            self.background_sample = scipy.sparse.load_npz(self.config.background_data_path)
            return

        train_x_path = os.path.join(default_config.processed_dir, "dataset_a", "X_train.npz")
        train_y_path = os.path.join(default_config.processed_dir, "dataset_a", "y_train.npy")

        if not os.path.exists(train_x_path) or not os.path.exists(train_y_path):
            raise FileNotFoundError("Training partition data required to sample background dataset.")

        X_train = scipy.sparse.load_npz(train_x_path)
        y_train = np.load(train_y_path)

        # Stratified deterministic sample: half benign, half malicious
        n_per_class = self.config.background_samples // 2
        np.random.seed(self.config.random_state)

        idx_0 = np.random.choice(np.where(y_train == 0)[0], size=n_per_class, replace=False)
        idx_1 = np.random.choice(np.where(y_train == 1)[0], size=n_per_class, replace=False)
        bg_indices = np.sort(np.concatenate([idx_0, idx_1]))

        self.background_sample = X_train[bg_indices].tocsr()
        scipy.sparse.save_npz(self.config.background_data_path, self.background_sample)

    @property
    def is_available(self) -> bool:
        """Return True if explainer and model dependencies are active."""
        return self._is_available

    def _generate_narrative(
        self,
        predicted_class: int,
        prob: float,
        top_pos: List[FeatureAttribution],
        top_neg: List[FeatureAttribution],
    ) -> str:
        """Generate human-readable narrative explaining the prediction rationale.

        Note on Semantics:
        SHAP values explain additive shifts in the uncalibrated ensemble linear decision
        margin f_bar(x), not calibrated probability points directly.
        - Positive contributions push the margin towards the malicious class.
        - Negative contributions push the margin towards the benign class.
        The calibrated champion model remains responsible for the final probability.
        """
        is_malicious = predicted_class == 1
        verdict_str = "MALICIOUS" if is_malicious else "BENIGN"
        prob_pct = f"{prob * 100.0:.2f}%"

        pos_names = [f"'{f.feature_name}' (+{f.shap_value:.3f})" for f in top_pos[:3]]
        neg_names = [f"'{f.feature_name}' ({f.shap_value:.3f})" for f in top_neg[:3]]

        pos_summary = ", ".join(pos_names) if pos_names else "none"
        neg_summary = ", ".join(neg_names) if neg_names else "none"

        if is_malicious:
            narrative = (
                f"Model classified query as {verdict_str} with {prob_pct} probability. "
                f"Decision margin was primarily shifted towards malicious by: {pos_summary}. "
                f"Counter-weight features shifting margin towards benign were: {neg_summary}. "
                f"Note: SHAP values explain the uncalibrated linear decision margin (f_bar), not calibrated "
                f"probability points directly. Feature contributions represent statistical associations learned by "
                f"the supervised model and do not constitute absolute deterministic proof of exploitability."
            )
        else:
            narrative = (
                f"Model classified query as {verdict_str} with {prob_pct} malicious probability. "
                f"Decision margin was primarily anchored towards benign by: {neg_summary}. "
                f"Weak malicious signals observed were: {pos_summary}. "
                f"Note: SHAP values explain the uncalibrated linear decision margin (f_bar), not calibrated "
                f"probability points directly. Low feature attribution indicates typical structural characteristics "
                f"consistent with benign database traffic."
            )
        return narrative

    def explain_query(
        self, raw_query: Optional[str], top_k: Optional[int] = None
    ) -> QueryExplanationResult:
        """Compute exact SHAP attributions and human-readable explanation for a query.

        Explanation Semantics:
        1. Explains the uncalibrated ensemble linear decision margin:
               f_bar(x) = w_bar.T @ x + b_bar
        2. Does NOT directly explain the calibrated malicious probability from predict_proba().
        3. Baseline (base_value) is E_bg[f_bar(x)] over the background dataset.
        4. Positive SHAP values increase margin towards malicious; negative decrease towards benign.
        5. SHAP values are not direct probability-point contributions.
        6. The calibrated champion model remains responsible for predicted class and probability.

        Args:
            raw_query: Raw SQL query string to explain.
            top_k: Number of positive and negative features to extract (default 10).

        Returns:
            QueryExplanationResult contract.
        """
        start_time = time.perf_counter()
        k = top_k or self.config.top_k

        if not self._is_available or self.explainer is None or self.pipeline is None:
            return QueryExplanationResult(
                raw_query="" if raw_query is None else str(raw_query),
                predicted_class=0,
                malicious_probability=0.0,
                decision_margin=0.0,
                base_value=0.0,
                top_positive_features=[],
                top_negative_features=[],
                human_readable_explanation="Explanation service unavailable: artifacts not loaded.",
                additivity_delta=0.0,
                inference_time_ms=0.0,
                status=ComponentStatus.DEGRADED if not self._is_available else ComponentStatus.ERROR,
                error_message=self._init_error or "Explainer not initialized",
            )

        clean_query = "" if raw_query is None else str(raw_query)

        try:
            # 1. Transform query using the fitted Phase 3 pipeline
            x_vec = self.pipeline.transform([clean_query])

            # 2. Get calibrated probability from Phase 4 champion model (CalibratedClassifierCV)
            # The champion model remains solely responsible for the actual prediction and probability
            probs = self.calibrated_model.predict_proba(x_vec)[0]
            malicious_prob = float(probs[1])
            predicted_class = int(malicious_prob >= 0.21)

            # 3. Decision margin from uncalibrated ensemble linear surrogate: f_bar(x) = w_bar.T @ x + b_bar
            decision_margin = float(
                (self.linear_surrogate.coef_ @ x_vec.T.toarray() + self.linear_surrogate.intercept_)[
                    0, 0
                ]
            )

            # 4. Compute exact SHAP values explaining f_bar(x) with baseline E_bg[f_bar(x)]
            shap_output = self.explainer(x_vec)
            shap_values = shap_output.values[0]
            base_value = float(shap_output.base_values[0])

            # 5. Check exact additivity: sum(phi_j) + base_value == decision_margin
            shap_sum = float(np.sum(shap_values)) + base_value
            additivity_delta = abs(shap_sum - decision_margin)

            # 6. Extract top positive and negative features
            top_pos_features: List[FeatureAttribution] = []
            top_neg_features: List[FeatureAttribution] = []

            # Non-zero or most impactful features
            pos_indices = np.where(shap_values > 0.0)[0]
            neg_indices = np.where(shap_values < 0.0)[0]

            sorted_pos = pos_indices[np.argsort(shap_values[pos_indices])[::-1]][:k]
            sorted_neg = neg_indices[np.argsort(shap_values[neg_indices])][:k]

            x_dense = x_vec.toarray()[0]

            for idx in sorted_pos:
                fname = (
                    self.feature_names[idx]
                    if idx < len(self.feature_names)
                    else f"feat_{idx}"
                )
                top_pos_features.append(
                    FeatureAttribution(
                        feature_name=fname,
                        feature_value=float(x_dense[idx]),
                        shap_value=float(shap_values[idx]),
                        direction="push_malicious",
                    )
                )

            for idx in sorted_neg:
                fname = (
                    self.feature_names[idx]
                    if idx < len(self.feature_names)
                    else f"feat_{idx}"
                )
                top_neg_features.append(
                    FeatureAttribution(
                        feature_name=fname,
                        feature_value=float(x_dense[idx]),
                        shap_value=float(shap_values[idx]),
                        direction="push_benign",
                    )
                )

            # 7. Generate human narrative
            narrative = self._generate_narrative(
                predicted_class, malicious_prob, top_pos_features, top_neg_features
            )

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0

            return QueryExplanationResult(
                raw_query=clean_query,
                predicted_class=predicted_class,
                malicious_probability=malicious_prob,
                decision_margin=decision_margin,
                base_value=base_value,
                top_positive_features=top_pos_features,
                top_negative_features=top_neg_features,
                human_readable_explanation=narrative,
                additivity_delta=additivity_delta,
                inference_time_ms=elapsed_ms,
                status=ComponentStatus.AVAILABLE,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return QueryExplanationResult(
                raw_query=clean_query,
                predicted_class=0,
                malicious_probability=0.0,
                decision_margin=0.0,
                base_value=0.0,
                top_positive_features=[],
                top_negative_features=[],
                human_readable_explanation="Explanation failed due to internal error.",
                additivity_delta=0.0,
                inference_time_ms=elapsed_ms,
                status=ComponentStatus.ERROR,
                error_message=f"SHAP explanation error: {str(exc)}",
            )

    def explain_batch(
        self, queries: List[str], top_k: Optional[int] = None
    ) -> List[QueryExplanationResult]:
        """Explain multiple queries sequentially, maintaining exact attribution for each."""
        return [self.explain_query(q, top_k=top_k) for q in queries]
