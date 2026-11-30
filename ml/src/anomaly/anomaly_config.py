"""Configuration for the SQLShield Unsupervised Anomaly Detection Engine (Phase 7).

Defines hyperparameters, filesystem paths, and feature contracts for Isolation Forest
outlier modeling on domain-engineered SQL features.
"""

import os
from dataclasses import dataclass, field
from typing import List, Optional, Union

from ml.src.config import default_config


@dataclass
class AnomalyConfig:
    """Hyperparameters and file paths for Isolation Forest Anomaly Detection."""

    # Model parameters
    n_estimators: int = 100
    contamination: float = 0.05
    max_samples: Union[str, int, float] = "auto"
    random_state: int = 42
    n_jobs: int = -1
    model_version: str = "1.0.0"

    # Number of numerical/structural features
    expected_features: int = 52

    # Score normalization bounds (empirical min/max of paper score on training partition)
    score_min: float = 0.30
    score_max: float = 0.70

    # Filesystem paths
    model_path: str = field(init=False)
    metadata_path: str = field(init=False)
    feature_extractor_path: str = field(init=False)
    anomaly_dir: str = field(init=False)

    def __post_init__(self) -> None:
        self.anomaly_dir = os.path.join(default_config.artifacts_dir, "anomaly")
        self.model_path = os.path.join(self.anomaly_dir, "isolation_forest_model.joblib")
        self.metadata_path = os.path.join(self.anomaly_dir, "isolation_forest_metadata.json")
        self.feature_extractor_path = os.path.join(
            default_config.artifacts_preprocessing_dir, "feature_extractor.joblib"
        )
