"""SQLShield Data Loader Module.

Loads and validates raw candidate datasets from disk, computes integrity
checksums, and maps labels into standard numeric representations.
"""

import os
import hashlib
from typing import Tuple, Dict, Any, Optional
import pandas as pd

from ml.src.config import PreprocessingConfig, default_config


def compute_sha256(filepath: str) -> str:
    """Computes the SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
    return sha256.hexdigest()


class DataLoader:
    """Manages loading, validation, and integrity checks of raw datasets."""

    def __init__(self, config: Optional[PreprocessingConfig] = None):
        self.config = config or default_config

    def verify_dataset_a_integrity(self) -> bool:
        """Verifies Dataset A against its canonical Phase 2 checksum."""
        expected_sha = (
            "0cbe84d443ae3c9b0cbf364c796ab255a72b7ca7137688e79c9a751be092bb95"
        )
        if not os.path.exists(self.config.dataset_a_raw_file):
            return False
        return compute_sha256(self.config.dataset_a_raw_file).lower() == expected_sha.lower()

    def load_dataset_a(self) -> pd.DataFrame:
        """Loads Dataset A (Normal and Malicious SQLi) from disk.

        Returns:
            pd.DataFrame: Contains original columns, cleaned query_str,
                          and binary target (1 = Malicious, 0 = Normal).
        """
        if not os.path.exists(self.config.dataset_a_raw_file):
            raise FileNotFoundError(
                f"Dataset A file not found at: {self.config.dataset_a_raw_file}"
            )

        df = pd.read_csv(self.config.dataset_a_raw_file, low_memory=False)

        # Ensure query string column is safely formatted as string
        df["raw_query"] = df["Query"].fillna("").astype(str)

        # Standardize target label into binary 0/1 integer
        # 'Type Attack' column contains 'Malicious' or 'Normal'
        df["target"] = (df["Type Attack"].str.strip().str.lower() == "malicious").astype(int)

        return df

    def load_dataset_d(self) -> pd.DataFrame:
        """Loads Dataset D (Superviz25-SQL sample) from disk.

        Returns:
            pd.DataFrame: Contains full queries and rich attack metadata.
        """
        if not os.path.exists(self.config.dataset_d_raw_file):
            raise FileNotFoundError(
                f"Dataset D file not found at: {self.config.dataset_d_raw_file}"
            )

        df = pd.read_csv(
            self.config.dataset_d_raw_file, on_bad_lines="skip", low_memory=False
        )

        df["raw_query"] = df["full_query"].fillna("").astype(str)
        df["target"] = df["label"].astype(int)

        return df
