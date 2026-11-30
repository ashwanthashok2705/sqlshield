"""Machine Learning Model Adapter for the SQLShield Hybrid Detection Engine.

Encapsulates loading, inference, and error isolation for the Phase 4 champion model
(Calibrated Linear SVM, EXP-06-SVM-C1.0) and fitted preprocessing pipeline.
"""

import os
import time
from typing import Any, List, Optional

import joblib
import numpy as np

from ml.src.config import default_config
from ml.src.hybrid.risk_result import ComponentStatus, MLDetectionResult
from ml.src.preprocessing.preprocessing_pipeline import SQLShieldPreprocessingPipeline


class MLModelAdapter:
    """Adapter bridging the Phase 4 trained model artifacts into the hybrid engine.
    
    Provides single and batch prediction methods, captures per-query inference latency,
    and isolates failures if artifacts are unavailable or inference encounters errors.
    """

    MODEL_ID = "EXP-06-SVM-C1.0"
    MODEL_VERSION = "1.0.0"
    OPERATING_THRESHOLD = 0.21

    def __init__(
        self,
        model_path: Optional[str] = None,
        pipeline_path: Optional[str] = None,
        operating_threshold: float = 0.21,
    ) -> None:
        self.operating_threshold = operating_threshold
        self.model_path = model_path or os.path.join(
            default_config.artifacts_dir, "models", "champion_model.joblib"
        )
        self.pipeline_path = pipeline_path or os.path.join(
            default_config.artifacts_preprocessing_dir, "fitted_pipeline.joblib"
        )

        self._model: Any = None
        self._pipeline: Optional[SQLShieldPreprocessingPipeline] = None
        self._is_available: bool = False
        self._init_error: Optional[str] = None

        self._load_artifacts()

    def _load_artifacts(self) -> None:
        """Safely load serialized pipeline and champion model without crashing."""
        try:
            if not os.path.exists(self.model_path):
                self._is_available = False
                self._init_error = f"Model artifact not found at {self.model_path}"
                return

            if not os.path.exists(self.pipeline_path):
                self._is_available = False
                self._init_error = f"Pipeline artifact not found at {self.pipeline_path}"
                return

            self._model = joblib.load(self.model_path)
            if os.path.isfile(self.pipeline_path):
                self._pipeline = joblib.load(self.pipeline_path)
            else:
                self._pipeline = SQLShieldPreprocessingPipeline.load(self.pipeline_path)
            self._is_available = True
            self._init_error = None
        except Exception as exc:
            self._is_available = False
            self._init_error = f"Failed to load ML artifacts: {str(exc)}"

    @property
    def is_available(self) -> bool:
        """Return True if model and pipeline are successfully loaded and ready."""
        return self._is_available

    def predict(self, raw_query: Optional[str]) -> MLDetectionResult:
        """Run ML inference on a single raw SQL query string.
        
        Args:
            raw_query: Raw SQL query string to evaluate.
            
        Returns:
            MLDetectionResult object with malicious probability and execution metrics.
        """
        start_time = time.perf_counter()

        if not self._is_available or self._model is None or self._pipeline is None:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return MLDetectionResult(
                model_id=self.MODEL_ID,
                model_version=self.MODEL_VERSION,
                malicious_probability=0.0,
                predicted_class=0,
                operating_threshold=self.operating_threshold,
                inference_time_ms=elapsed_ms,
                status=ComponentStatus.UNAVAILABLE,
                error_message=self._init_error or "ML model component is unavailable.",
            )

        query_str = "" if raw_query is None else str(raw_query)

        try:
            # Transform raw query through the fitted Phase 3 preprocessing pipeline
            feature_vector = self._pipeline.process_single(query_str)

            # Predict calibrated probability of malicious class (index 1)
            if hasattr(self._model, "predict_proba"):
                probs = self._model.predict_proba(feature_vector)
                malicious_prob = float(probs[0, 1])
            else:
                pred = self._model.predict(feature_vector)
                malicious_prob = float(pred[0])

            predicted_class = 1 if malicious_prob >= self.operating_threshold else 0
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0

            return MLDetectionResult(
                model_id=self.MODEL_ID,
                model_version=self.MODEL_VERSION,
                malicious_probability=malicious_prob,
                predicted_class=predicted_class,
                operating_threshold=self.operating_threshold,
                inference_time_ms=elapsed_ms,
                status=ComponentStatus.AVAILABLE,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return MLDetectionResult(
                model_id=self.MODEL_ID,
                model_version=self.MODEL_VERSION,
                malicious_probability=0.0,
                predicted_class=0,
                operating_threshold=self.operating_threshold,
                inference_time_ms=elapsed_ms,
                status=ComponentStatus.ERROR,
                error_message=f"Inference error: {str(exc)}",
            )

    def predict_batch(self, queries: List[str]) -> List[MLDetectionResult]:
        """Run ML inference across a batch of raw SQL query strings.
        
        Args:
            queries: List of raw SQL query strings.
            
        Returns:
            List of MLDetectionResult objects corresponding to each input.
        """
        if not queries:
            return []

        start_time = time.perf_counter()

        if not self._is_available or self._model is None or self._pipeline is None:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            per_query_ms = elapsed_ms / len(queries)
            return [
                MLDetectionResult(
                    model_id=self.MODEL_ID,
                    model_version=self.MODEL_VERSION,
                    malicious_probability=0.0,
                    predicted_class=0,
                    operating_threshold=self.operating_threshold,
                    inference_time_ms=per_query_ms,
                    status=ComponentStatus.UNAVAILABLE,
                    error_message=self._init_error or "ML model component is unavailable.",
                )
                for _ in queries
            ]

        try:
            # Batch transform queries through the fitted preprocessing pipeline
            safe_queries = ["" if q is None else str(q) for q in queries]
            feature_matrix = self._pipeline.transform(safe_queries)

            if hasattr(self._model, "predict_proba"):
                probs = self._model.predict_proba(feature_matrix)
                malicious_probs = probs[:, 1]
            else:
                preds = self._model.predict(feature_matrix)
                malicious_probs = preds

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            per_query_ms = elapsed_ms / len(queries)

            results: List[MLDetectionResult] = []
            for prob in malicious_probs:
                p_val = float(prob)
                pred_cls = 1 if p_val >= self.operating_threshold else 0
                results.append(
                    MLDetectionResult(
                        model_id=self.MODEL_ID,
                        model_version=self.MODEL_VERSION,
                        malicious_probability=p_val,
                        predicted_class=pred_cls,
                        operating_threshold=self.operating_threshold,
                        inference_time_ms=per_query_ms,
                        status=ComponentStatus.AVAILABLE,
                    )
                )
            return results
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            per_query_ms = elapsed_ms / len(queries)
            return [
                MLDetectionResult(
                    model_id=self.MODEL_ID,
                    model_version=self.MODEL_VERSION,
                    malicious_probability=0.0,
                    predicted_class=0,
                    operating_threshold=self.operating_threshold,
                    inference_time_ms=per_query_ms,
                    status=ComponentStatus.ERROR,
                    error_message=f"Batch inference error: {str(exc)}",
                )
                for _ in queries
            ]
