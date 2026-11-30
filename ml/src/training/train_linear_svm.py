"""SQLShield Linear Support Vector Machine (LinearSVM) Training Module.

Implements LinearSVC training, probability calibration via CalibratedClassifierCV
using group-aware cross-validation on training data only, and feature inspection.
"""

import time
from typing import Dict, Any, List, Optional, Tuple, Union
import numpy as np
import scipy.sparse as sp
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import StratifiedGroupKFold, GroupKFold


class LinearSVMTrainer:
    """Trainer for calibrated Linear Support Vector Machine models."""

    def __init__(
        self,
        C: float = 1.0,
        max_iter: int = 2000,
        class_weight: Optional[str] = None,
        random_state: int = 42,
        calibrate: bool = True,
        calibration_cv_splits: int = 3,
    ):
        self.C = C
        self.max_iter = max_iter
        self.class_weight = class_weight
        self.random_state = random_state
        self.calibrate = calibrate
        self.calibration_cv_splits = calibration_cv_splits

        self.base_estimator = LinearSVC(
            C=self.C,
            penalty="l2",
            loss="squared_hinge",
            dual="auto",
            class_weight=self.class_weight,
            max_iter=self.max_iter,
            random_state=self.random_state,
        )

        if self.calibrate:
            # Group-aware cross-validation during calibration
            self.cv_splitter = GroupKFold(n_splits=self.calibration_cv_splits)
            self.model = CalibratedClassifierCV(
                estimator=self.base_estimator,
                method="sigmoid",
                cv=self.cv_splitter,
            )
        else:
            self.model = self.base_estimator

        self.training_time_sec: float = 0.0

    def fit(
        self,
        X_train: sp.csr_matrix,
        y_train: np.ndarray,
        groups: Optional[np.ndarray] = None,
    ) -> "LinearSVMTrainer":
        """Fits the model (and group-aware calibration) strictly on training data."""
        t0 = time.time()
        if self.calibrate:
            if groups is not None:
                cv_splits = list(
                    GroupKFold(n_splits=self.calibration_cv_splits).split(
                        X_train, y_train, groups=groups
                    )
                )
                self.model = CalibratedClassifierCV(
                    estimator=self.base_estimator,
                    method="sigmoid",
                    cv=cv_splits,
                )
            else:
                self.model = CalibratedClassifierCV(
                    estimator=self.base_estimator,
                    method="sigmoid",
                    cv=self.calibration_cv_splits,
                )
            self.model.fit(X_train, y_train)
        else:
            self.model = self.base_estimator
            self.model.fit(X_train, y_train)
        self.training_time_sec = float(time.time() - t0)
        return self

    def predict_proba(self, X: sp.csr_matrix) -> np.ndarray:
        """Returns predicted probabilities for the positive (malicious) class."""
        if hasattr(self.model, "predict_proba"):
            return self.model.predict_proba(X)[:, 1]
        # Fallback to normalized decision function if uncalibrated
        df = self.model.decision_function(X)
        return 1.0 / (1.0 + np.exp(-df))

    def predict(self, X: sp.csr_matrix, threshold: float = 0.5) -> np.ndarray:
        """Returns binary predictions at the specified decision threshold."""
        proba = self.predict_proba(X)
        return (proba >= threshold).astype(int)

    def get_top_features(
        self, feature_names: List[str], top_n: int = 20
    ) -> Dict[str, List[Tuple[str, float]]]:
        """Extracts top positive and negative features from underlying LinearSVC weights."""
        if hasattr(self.model, "calibrated_classifiers_"):
            # Average coefficients across calibrated fold estimators
            coefs = np.mean(
                [clf.estimator.coef_[0] for clf in self.model.calibrated_classifiers_],
                axis=0,
            )
        else:
            coefs = self.model.coef_[0]

        top_pos_idx = np.argsort(coefs)[-top_n:][::-1]
        top_neg_idx = np.argsort(coefs)[:top_n]

        return {
            "top_malicious_features": [
                (feature_names[i], float(coefs[i])) for i in top_pos_idx
            ],
            "top_benign_features": [
                (feature_names[i], float(coefs[i])) for i in top_neg_idx
            ],
        }
