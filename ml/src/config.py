"""SQLShield Preprocessing & Feature Engineering Configuration.

Centralizes all file system paths, hyperparameters, split ratios,
and serialization settings for Phase 3.
"""

import os
from dataclasses import dataclass, field
from typing import Tuple, List, Optional


@dataclass
class PreprocessingConfig:
    """Configuration hyperparameters and paths for data preprocessing."""

    # Base filesystem paths
    base_dir: str = field(
        default_factory=lambda: os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..")
        )
    )
    raw_dir: str = field(init=False)
    processed_dir: str = field(init=False)
    artifacts_dir: str = field(init=False)
    config_dir: str = field(init=False)

    # Dataset file locations
    dataset_a_raw_file: str = field(init=False)
    dataset_d_raw_file: str = field(init=False)

    # Processed target directories
    dataset_a_processed_dir: str = field(init=False)
    dataset_d_processed_dir: str = field(init=False)
    artifacts_preprocessing_dir: str = field(init=False)

    # Normalization parameters
    max_url_decode_depth: int = 3
    decode_hex_literals: bool = True
    normalize_whitespace: bool = True
    lowercase_for_tfidf: bool = True

    # Word-level TF-IDF hyperparameters
    word_ngram_range: Tuple[int, int] = (1, 2)
    word_max_features: int = 5000
    word_min_df: int = 2
    word_token_pattern: str = (
        r"(?u)\b\w+\b|--|/\*|\*/|!=|<=|>=|<>|==|&&|\|\||[;='\"#()]"
    )

    # Character-level TF-IDF hyperparameters
    char_ngram_range: Tuple[int, int] = (3, 5)
    char_max_features: int = 10000
    char_min_df: int = 5

    # Split proportions and deterministic seed
    train_ratio: float = 0.70
    val_ratio: float = 0.15
    test_ratio: float = 0.15
    random_seed: int = 42

    def __post_init__(self):
        self.raw_dir = os.path.join(self.base_dir, "ml", "data", "raw")
        self.processed_dir = os.path.join(self.base_dir, "ml", "data", "processed")
        self.artifacts_dir = os.path.join(self.base_dir, "ml", "artifacts")
        self.config_dir = os.path.join(self.base_dir, "ml", "config")

        self.dataset_a_raw_file = os.path.join(
            self.raw_dir, "dataset_a", "Normal &Malicious SQLi.csv"
        )
        self.dataset_d_raw_file = os.path.join(
            self.raw_dir, "dataset_d", "dataset_sample.csv"
        )

        self.dataset_a_processed_dir = os.path.join(self.processed_dir, "dataset_a")
        self.dataset_d_processed_dir = os.path.join(self.processed_dir, "dataset_d")
        self.artifacts_preprocessing_dir = os.path.join(
            self.artifacts_dir, "preprocessing"
        )

        # Ensure directories exist
        os.makedirs(self.dataset_a_processed_dir, exist_ok=True)
        os.makedirs(self.dataset_d_processed_dir, exist_ok=True)
        os.makedirs(self.artifacts_preprocessing_dir, exist_ok=True)
        os.makedirs(self.config_dir, exist_ok=True)


# Default global instance
default_config = PreprocessingConfig()
