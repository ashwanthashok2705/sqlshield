"""Isolation Forest Anomaly Detector implementation for SQLShield (Phase 7).

Provides unsupervised detection of structural and lexical SQL anomalies using the 52 domain
features extracted by SQLFeatureExtractor.
"""

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple, Union

import joblib
import numpy as np
import scipy.sparse
from sklearn.ensemble import IsolationForest


from ml.src.anomaly.anomaly_config import AnomalyConfig
from ml.src.anomaly.anomaly_result import AnomalyDetectionResult, ComponentStatus
from ml.src.preprocessing.feature_extractor import SQLFeatureExtractor



class IsolationForestDetector:
    """Unsupervised anomaly detector for SQL injection detection.

    Fits an ensemble of isolation trees on domain-engineered SQL features to score
    structural and syntactic deviance without requiring attack labels.
    """

    MODEL_ID = "ISO-FOREST-52F"

    def __init__(self, config: Optional[AnomalyConfig] = None) -> None:
        self.config = config or AnomalyConfig()
        self.model: Optional[IsolationForest] = None
        self.feature_extractor: Optional[SQLFeatureExtractor] = None
        self.feature_names_: List[str] = []
        self.feature_means_: Optional[np.ndarray] = None
        self.feature_stds_: Optional[np.ndarray] = None
        self.threshold_: float = 0.50

        self._is_available: bool = False
        self._init_error: Optional[str] = None

        self._load_artifacts()

    def _load_artifacts(self) -> None:
        """Safely load serialized Isolation Forest model, metadata, and feature extractor."""
        try:
            if not os.path.exists(self.config.model_path):
                self._is_available = False
                self._init_error = f"Model artifact not found at {self.config.model_path}"
                return

            if not os.path.exists(self.config.feature_extractor_path):
                self._is_available = False
                self._init_error = (
                    f"Feature extractor artifact not found at {self.config.feature_extractor_path}"
                )
                return

            self.model = joblib.load(self.config.model_path)
            self.feature_extractor = joblib.load(self.config.feature_extractor_path)

            if hasattr(self.model, "offset_"):
                self.threshold_ = float(-self.model.offset_)

            # Load metadata if available
            if os.path.exists(self.config.metadata_path):
                with open(self.config.metadata_path, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                self.feature_names_ = meta.get("feature_names", [])
                if "feature_means" in meta and meta["feature_means"]:
                    self.feature_means_ = np.array(meta["feature_means"], dtype=np.float32)
                if "feature_stds" in meta and meta["feature_stds"]:
                    self.feature_stds_ = np.array(meta["feature_stds"], dtype=np.float32)

            if not self.feature_names_ and hasattr(self.feature_extractor, "feature_names_"):
                self.feature_names_ = list(self.feature_extractor.feature_names_)

            self._is_available = True
            self._init_error = None
        except Exception as exc:
            self._is_available = False
            self._init_error = f"Failed to initialize anomaly detector: {str(exc)}"

    @property
    def is_available(self) -> bool:
        """Return True if model and feature extractor are loaded and ready."""
        return self._is_available

    def fit(
        self,
        X: np.ndarray,
        feature_names: Optional[List[str]] = None,
    ) -> "IsolationForestDetector":
        """Train Isolation Forest on unlabeled feature matrix X.

        Args:
            X: 2D array of shape (n_samples, n_features).
            feature_names: Optional list of feature names.

        Returns:
            self
        """
        if feature_names is not None:
            self.feature_names_ = list(feature_names)
        elif self.feature_extractor and hasattr(self.feature_extractor, "feature_names_"):
            self.feature_names_ = list(self.feature_extractor.feature_names_)

        self.model = IsolationForest(
            n_estimators=self.config.n_estimators,
            contamination=self.config.contamination,
            max_samples=self.config.max_samples,
            random_state=self.config.random_state,
            n_jobs=self.config.n_jobs,
        )
        self.model.fit(X)
        self.threshold_ = float(-self.model.offset_)

        self.feature_means_ = np.mean(X, axis=0).astype(np.float32)
        self.feature_stds_ = np.std(X, axis=0).astype(np.float32)
        # Avoid division by zero
        self.feature_stds_[self.feature_stds_ == 0.0] = 1.0

        self._is_available = True
        self._init_error = None
        return self

    def save(self, output_dir: Optional[str] = None) -> None:
        """Serialize model, metadata, and configuration to disk."""
        if self.model is None:
            raise ValueError("Cannot save an unfitted Isolation Forest model.")

        save_dir = output_dir or self.config.anomaly_dir
        os.makedirs(save_dir, exist_ok=True)

        model_path = os.path.join(save_dir, "isolation_forest_model.joblib")
        meta_path = os.path.join(save_dir, "isolation_forest_metadata.json")

        joblib.dump(self.model, model_path)

        metadata = {
            "model_id": self.MODEL_ID,
            "model_version": self.config.model_version,
            "n_estimators": self.config.n_estimators,
            "contamination": self.config.contamination,
            "max_samples": self.config.max_samples,
            "random_state": self.config.random_state,
            "threshold": self.threshold_,
            "feature_names": self.feature_names_,
            "feature_means": self.feature_means_.tolist() if self.feature_means_ is not None else [],
            "feature_stds": self.feature_stds_.tolist() if self.feature_stds_ is not None else [],
            "score_min": self.config.score_min,
            "score_max": self.config.score_max,
        }
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

    def _normalize_score(self, anomaly_score: float) -> float:
        """Map paper anomaly score s(x) to [0.0, 1.0] scale."""
        span = self.config.score_max - self.config.score_min
        if span <= 0:
            return 0.5
        norm = (anomaly_score - self.config.score_min) / span
        return float(np.clip(norm, 0.0, 1.0))

    def _get_top_deviating_features(
        self, feature_vector: np.ndarray, top_k: int = 5
    ) -> List[Dict[str, Any]]:
        """Identify features with highest positive z-score deviance."""
        if (
            self.feature_means_ is None
            or self.feature_stds_ is None
            or len(self.feature_names_) != len(feature_vector)
        ):
            return []

        z_scores = (feature_vector - self.feature_means_) / self.feature_stds_
        # Sort descending by z_score
        top_indices = np.argsort(z_scores)[::-1][:top_k]

        deviating: List[Dict[str, Any]] = []
        for idx in top_indices:
            if z_scores[idx] > 1.0:  # Only report features at least 1 std above mean
                deviating.append(
                    {
                        "feature_name": self.feature_names_[idx],
                        "value": float(feature_vector[idx]),
                        "mean": float(self.feature_means_[idx]),
                        "z_score": round(float(z_scores[idx]), 2),
                    }
                )
        return deviating

    def predict(self, raw_query: Optional[str]) -> AnomalyDetectionResult:
        """Perform anomaly inference on a single SQL query string.

        Args:
            raw_query: Raw SQL query string to evaluate.

        Returns:
            AnomalyDetectionResult contract.
        """
        start_time = time.perf_counter()

        if not self._is_available or self.model is None:
            return AnomalyDetectionResult(
                model_id=self.MODEL_ID,
                model_version=self.config.model_version,
                raw_score=0.0,
                anomaly_score=0.0,
                normalized_score=0.0,
                is_anomaly=False,
                threshold=self.threshold_,
                inference_time_ms=0.0,
                status=ComponentStatus.DEGRADED if not self._is_available else ComponentStatus.ERROR,
                error_message=self._init_error or "Model not loaded",
            )

        clean_query = "" if raw_query is None else str(raw_query)

        try:
            # Extract 52 numerical/structural features
            if self.feature_extractor is not None:
                feat_vec = self.feature_extractor.extract_features_single(clean_query)
            else:
                extractor = SQLFeatureExtractor()
                feat_vec = extractor.extract_features_single(clean_query)

            x_arr = np.array([feat_vec], dtype=np.float32)

            # Optimized single tree-traversal: derive raw decision score directly from paper score
            # In scikit-learn: decision_function(X) = score_samples(X) - offset_
            # Since paper_score = -score_samples(X), raw_score = -paper_score - offset_ (numerically identical)
            paper_score = float(-self.model.score_samples(x_arr)[0])
            raw_score = float(-paper_score - self.model.offset_)
            norm_score = self._normalize_score(paper_score)
            is_anom = bool(raw_score < 0.0)


            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            top_deviations = self._get_top_deviating_features(feat_vec)

            return AnomalyDetectionResult(
                model_id=self.MODEL_ID,
                model_version=self.config.model_version,
                raw_score=raw_score,
                anomaly_score=paper_score,
                normalized_score=norm_score,
                is_anomaly=is_anom,
                threshold=self.threshold_,
                inference_time_ms=elapsed_ms,
                feature_count=len(feat_vec),
                top_deviating_features=top_deviations,
                status=ComponentStatus.AVAILABLE,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return AnomalyDetectionResult(
                model_id=self.MODEL_ID,
                model_version=self.config.model_version,
                raw_score=0.0,
                anomaly_score=0.0,
                normalized_score=0.0,
                is_anomaly=False,
                threshold=self.threshold_,
                inference_time_ms=elapsed_ms,
                status=ComponentStatus.ERROR,
                error_message=f"Anomaly inference error: {str(exc)}",
            )

    def predict_batch(self, queries: List[str]) -> List[AnomalyDetectionResult]:
        """Perform vectorized batch anomaly inference on multiple SQL query strings.

        Args:
            queries: List of raw SQL query strings.

        Returns:
            List of AnomalyDetectionResult contracts.
        """
        if not queries:
            return []

        start_time = time.perf_counter()

        if not self._is_available or self.model is None:
            return [
                AnomalyDetectionResult(
                    model_id=self.MODEL_ID,
                    model_version=self.config.model_version,
                    raw_score=0.0,
                    anomaly_score=0.0,
                    normalized_score=0.0,
                    is_anomaly=False,
                    threshold=self.threshold_,
                    inference_time_ms=0.0,
                    status=ComponentStatus.DEGRADED,
                    error_message=self._init_error or "Model not loaded",
                )
                for _ in queries
            ]

        try:
            # Batch feature extraction
            if self.feature_extractor is not None:
                feat_matrix = self.feature_extractor.transform(queries)
            else:
                extractor = SQLFeatureExtractor()
                feat_matrix = extractor.transform(queries)

            if scipy.sparse.issparse(feat_matrix):
                feat_arr = feat_matrix.toarray().astype(np.float32)
            else:
                feat_arr = np.asarray(feat_matrix, dtype=np.float32)

            # Optimized batch tree-traversal: derive raw decision scores directly from paper scores
            paper_scores = -self.model.score_samples(feat_arr)
            raw_scores = -paper_scores - self.model.offset_


            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            per_query_ms = elapsed_ms / len(queries)

            results: List[AnomalyDetectionResult] = []
            for i in range(len(queries)):
                r_score = float(raw_scores[i])
                p_score = float(paper_scores[i])
                n_score = self._normalize_score(p_score)
                is_anom = bool(r_score < 0.0)
                top_dev = self._get_top_deviating_features(feat_arr[i])

                results.append(
                    AnomalyDetectionResult(
                        model_id=self.MODEL_ID,
                        model_version=self.config.model_version,
                        raw_score=r_score,
                        anomaly_score=p_score,
                        normalized_score=n_score,
                        is_anomaly=is_anom,
                        threshold=self.threshold_,
                        inference_time_ms=per_query_ms,
                        feature_count=feat_arr.shape[1],
                        top_deviating_features=top_dev,
                        status=ComponentStatus.AVAILABLE,
                    )
                )
            return results
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            per_query_ms = elapsed_ms / len(queries)
            return [
                AnomalyDetectionResult(
                    model_id=self.MODEL_ID,
                    model_version=self.config.model_version,
                    raw_score=0.0,
                    anomaly_score=0.0,
                    normalized_score=0.0,
                    is_anomaly=False,
                    threshold=self.threshold_,
                    inference_time_ms=per_query_ms,
                    status=ComponentStatus.ERROR,
                    error_message=f"Batch anomaly inference error: {str(exc)}",
                )
                for _ in queries
            ]
