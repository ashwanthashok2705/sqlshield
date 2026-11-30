"""SQLShield Random Forest Training Module.

Implements Random Forest classifier training, hyperparameter tuning,
and feature importance extraction on sparse TF-IDF and domain features.
"""

import time
from typing import Dict, Any, List, Optional, Tuple
import numpy as np
import scipy.sparse as sp
from sklearn.ensemble import RandomForestClassifier


class RandomForestTrainer:
    """Trainer for Random Forest ensemble models."""

    def __init__(
        self,
        n_estimators: int = 100,
        max_depth: Optional[int] = 25,
        min_samples_split: int = 5,
        min_samples_leaf: int = 2,
        max_features: str = "sqrt",
        class_weight: Optional[str] = "balanced",
        random_state: int = 42,
        n_jobs: int = -1,
    ):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.min_samples_leaf = min_samples_leaf
        self.max_features = max_features
        self.class_weight = class_weight
        self.random_state = random_state
        self.n_jobs = n_jobs

        self.model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            min_samples_split=self.min_samples_split,
            min_samples_leaf=self.min_samples_leaf,
            max_features=self.max_features,
            class_weight=self.class_weight,
            random_state=self.random_state,
            n_jobs=self.n_jobs,
        )
        self.training_time_sec: float = 0.0

    def fit(self, X_train: sp.csr_matrix, y_train: np.ndarray) -> "RandomForestTrainer":
        """Fits Random Forest strictly on training data."""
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
    ) -> List[Tuple[str, float]]:
        """Extracts top features by Gini feature importance."""
        importances = self.model.feature_importances_
        top_idx = np.argsort(importances)[-top_n:][::-1]
        return [(feature_names[i], float(importances[i])) for i in top_idx]
