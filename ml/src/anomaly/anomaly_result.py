"""Result contracts and data structures for Unsupervised Anomaly Detection (Phase 7).

Defines the AnomalyDetectionResult contract exposing raw decision scores, paper anomaly
scores, normalized anomaly scores in [0.0, 1.0], categorical flags, and status.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ComponentStatus(str, Enum):
    """Operating status of an individual detection component."""
    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    DEGRADED = "DEGRADED"
    ERROR = "ERROR"



@dataclass(frozen=True)
class AnomalyDetectionResult:
    """Detection results from the Phase 7 Isolation Forest Anomaly Detector.

    Attributes:
        model_id: Unique model identifier (e.g. "ISO-FOREST-52F").
        model_version: Version string for the deployed anomaly detector.
        raw_score: Raw decision score from sklearn decision_function.
                   Values < 0.0 denote anomalies, values >= 0.0 denote normal queries.
        anomaly_score: Paper anomaly score s(x, n) = -score_samples(x).
                       Values range in [0.0, 1.0]; higher values denote greater anomaly.
        normalized_score: Linearly normalized anomaly score mapped to [0.0, 1.0].
                          0.0 = highly typical query, 1.0 = severe structural outlier.
        is_anomaly: Boolean flag indicating if query exceeds the anomaly threshold.
        threshold: Decision threshold for the anomaly_score (equals -offset_).
        inference_time_ms: Wall-clock latency for feature extraction and inference in ms.
        feature_count: Number of features evaluated (default 52).
        top_deviating_features: Optional list of top features with unusual values.
        status: Operating status (AVAILABLE, UNAVAILABLE, DEGRADED, ERROR).
        error_message: Optional error message if evaluation failed.
    """

    model_id: str
    model_version: str
    raw_score: float
    anomaly_score: float
    normalized_score: float
    is_anomaly: bool
    threshold: float
    inference_time_ms: float = 0.0
    feature_count: int = 52
    top_deviating_features: Optional[List[Dict[str, Any]]] = None
    status: ComponentStatus = ComponentStatus.AVAILABLE
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert anomaly result contract to a JSON-serializable dictionary."""
        return {
            "model_id": self.model_id,
            "model_version": self.model_version,
            "raw_score": round(self.raw_score, 6),
            "anomaly_score": round(self.anomaly_score, 6),
            "normalized_score": round(self.normalized_score, 4),
            "is_anomaly": self.is_anomaly,
            "threshold": round(self.threshold, 6),
            "inference_time_ms": round(self.inference_time_ms, 4),
            "feature_count": self.feature_count,
            "top_deviating_features": self.top_deviating_features,
            "status": self.status.value,
            "error_message": self.error_message,
        }
