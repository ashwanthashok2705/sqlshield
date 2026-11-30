"""SQLShield Logistic Regression Training Module.

Implements L2-regularized Logistic Regression training, hyperparameter tuning,
and feature coefficient inspection on high-dimensional sparse representations.
"""

import time
from typing import Dict, Any, List, Optional, Tuple
import numpy as np
import scipy.sparse as sp
from sklearn.linear_model import LogisticRegression


class LogisticRegressionTrainer:
    """Trainer for Logistic Regression baseline and tuned models."""

    def __init__(
        self,
        C: float = 1.0,
        max_iter: int = 500,
        class_weight: Optional[str] = None,
        solver: str = "lbfgs",
        random_state: int = 42,
    ):
        self.C = C
        self.max_iter = max_iter
        self.class_weight = class_weight
        self.solver = solver
        self.random_state = random_state

        self.model = LogisticRegression(
            C=self.C,
            solver=self.solver,
            max_iter=self.max_iter,
            class_weight=self.class_weight,
            random_state=self.random_state,
        )
        self.training_time_sec: float = 0.0

    def fit(self, X_train: sp.csr_matrix, y_train: np.ndarray) -> "LogisticRegressionTrainer":
        """Fits the model on the training feature matrix."""
        t0 = time.time()
        self.model.fit(X_train, y_train)
        self.training_time_sec = float(time.time() - t0)
        return self

    def predict_proba(self, X: sp.csr_matrix) -> np.ndarray:
        """Returns predicted probabilities for the positive (malicious) class."""
        return self.model.predict_proba(X)[:, 1]

    def predict(self, X: sp.csr_matrix, threshold: float = 0.5) -> np.ndarray:
        """Returns binary predictions at the specified decision threshold."""
        proba = self.predict_proba(X)
        return (proba >= threshold).astype(int)

    def get_top_features(
        self, feature_names: List[str], top_n: int = 20
    ) -> Dict[str, List[Tuple[str, float]]]:
        """Extracts top positive (malicious) and negative (benign) weighted features."""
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
