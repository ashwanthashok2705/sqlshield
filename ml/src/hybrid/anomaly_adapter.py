"""Anomaly Detection Adapter for the SQLShield Hybrid Detection Engine.

Encapsulates loading, inference, and error isolation for the Phase 7 Isolation Forest
unsupervised anomaly detector within the hybrid architecture (Observation Mode).
"""

from typing import List, Optional

from ml.src.anomaly.anomaly_config import AnomalyConfig
from ml.src.anomaly.anomaly_result import AnomalyDetectionResult
from ml.src.anomaly.isolation_forest_detector import IsolationForestDetector
from ml.src.hybrid.risk_result import ComponentStatus


class AnomalyDetectorAdapter:
    """Adapter bridging Phase 7 Isolation Forest anomaly detector into the hybrid engine.

    Provides single and batch prediction methods with complete fault isolation.
    Operates in observation mode to supply complementary anomaly telemetry without
    affecting the Phase 6 deterministic policy or risk scoring.
    """

    MODEL_ID = "ISO-FOREST-52F"
    MODEL_VERSION = "1.0.0"

    def __init__(
        self,
        config: Optional[AnomalyConfig] = None,
        detector: Optional[IsolationForestDetector] = None,
    ) -> None:
        self.config = config or AnomalyConfig()
        self.detector = detector or IsolationForestDetector(config=self.config)

    @property
    def is_available(self) -> bool:
        """Return True if detector is successfully loaded and ready."""
        return self.detector.is_available

    def predict(self, raw_query: Optional[str]) -> AnomalyDetectionResult:
        """Evaluate a single SQL query for structural and syntactic anomalies.

        Guarantees exception safety: internal errors return degraded status contracts
        without propagating unhandled exceptions to the hybrid engine.

        Args:
            raw_query: Raw SQL query string to evaluate.

        Returns:
            AnomalyDetectionResult contract.
        """
        try:
            return self.detector.predict(raw_query)
        except Exception as exc:
            return AnomalyDetectionResult(
                model_id=self.MODEL_ID,
                model_version=self.MODEL_VERSION,
                raw_score=0.0,
                anomaly_score=0.0,
                normalized_score=0.0,
                is_anomaly=False,
                threshold=0.50,
                inference_time_ms=0.0,
                status=ComponentStatus.ERROR,
                error_message=f"Anomaly adapter caught exception: {str(exc)}",
            )

    def predict_batch(self, queries: List[str]) -> List[AnomalyDetectionResult]:
        """Evaluate a batch of SQL queries for anomalies with vectorized batch execution.

        Args:
            queries: List of raw SQL query strings.

        Returns:
            List of AnomalyDetectionResult contracts.
        """
        try:
            return self.detector.predict_batch(queries)
        except Exception as exc:
            return [
                AnomalyDetectionResult(
                    model_id=self.MODEL_ID,
                    model_version=self.MODEL_VERSION,
                    raw_score=0.0,
                    anomaly_score=0.0,
                    normalized_score=0.0,
                    is_anomaly=False,
                    threshold=0.50,
                    inference_time_ms=0.0,
                    status=ComponentStatus.ERROR,
                    error_message=f"Batch anomaly adapter caught exception: {str(exc)}",
                )
                for _ in queries
            ]
