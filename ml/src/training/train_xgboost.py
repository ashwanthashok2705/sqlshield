"""SQLShield XGBoost Training Module.

Implements XGBoost gradient boosted decision tree classifier training,
hyperparameter tuning, and feature importance extraction on sparse matrices.
"""

import time
from typing import Dict, Any, List, Optional, Tuple
import numpy as np
import scipy.sparse as sp
from xgboost import XGBClassifier


class XGBoostTrainer:
    """Trainer for XGBoost gradient boosted decision tree models."""

    def __init__(
        self,
        n_estimators: int = 100,
        max_depth: int = 6,
        learning_rate: float = 0.1,
        subsample: float = 0.8,
        colsample_bytree: float = 0.8,
        random_state: int = 42,
        n_jobs: int = -1,
    ):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.learning_rate = learning_rate
        self.subsample = subsample
        self.colsample_bytree = colsample_bytree
        self.random_state = random_state
        self.n_jobs = n_jobs

        self.model = XGBClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            learning_rate=self.learning_rate,
            subsample=self.subsample,
            colsample_bytree=self.colsample_bytree,
            objective="binary:logistic",
            eval_metric="logloss",
            random_state=self.random_state,
            n_jobs=self.n_jobs,
        )
        self.training_time_sec: float = 0.0

    def fit(
        self,
        X_train: sp.csr_matrix,
        y_train: np.ndarray,
        eval_set: Optional[List[Tuple[sp.csr_matrix, np.ndarray]]] = None,
    ) -> "XGBoostTrainer":
        """Fits XGBoost strictly on training data (with optional validation monitoring)."""
        t0 = time.time()
        if eval_set is not None:
            self.model.fit(X_train, y_train, eval_set=eval_set, verbose=False)
        else:
            self.model.fit(X_train, y_train, verbose=False)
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
    ) -> List[Tuple[str, float]]:
        """Extracts top features by gain/weight importance."""
        importances = self.model.feature_importances_
        top_idx = np.argsort(importances)[-top_n:][::-1]
        return [(feature_names[i], float(importances[i])) for i in top_idx]
