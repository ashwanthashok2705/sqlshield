"""SQLShield End-to-End Preprocessing Pipeline.

Combines text normalization, dual word/character TF-IDF, and numerical feature
extraction into an immutable, serializable, and inference-ready pipeline.
"""

import os
import json
from typing import List, Dict, Any, Union, Optional
import numpy as np
import pandas as pd
from scipy import sparse
import joblib

from ml.src.config import PreprocessingConfig, default_config
from ml.src.preprocessing.text_normalizer import TextNormalizer
from ml.src.preprocessing.tfidf_transformer import DualTFIDFTransformer
from ml.src.preprocessing.feature_extractor import SQLFeatureExtractor


class SQLShieldPreprocessingPipeline:
    """Full preprocessing pipeline for SQLShield SQL injection detection.

    Processes raw payload text through text normalization, extracts domain-specific
    numerical/structural metrics, generates dual TF-IDF n-grams, and combines them
    into a sparse CSR feature matrix.
    """

    def __init__(self, config: Optional[PreprocessingConfig] = None):
        self.config = config or default_config

        self.normalizer = TextNormalizer(
            max_url_decode_depth=self.config.max_url_decode_depth,
            decode_hex=self.config.decode_hex_literals,
            normalize_whitespace=self.config.normalize_whitespace,
        )

        self.tfidf_transformer = DualTFIDFTransformer(
            word_ngram_range=self.config.word_ngram_range,
            word_max_features=self.config.word_max_features,
            word_min_df=self.config.word_min_df,
            word_token_pattern=self.config.word_token_pattern,
            char_ngram_range=self.config.char_ngram_range,
            char_max_features=self.config.char_max_features,
            char_min_df=self.config.char_min_df,
        )

        self.feature_extractor = SQLFeatureExtractor(return_sparse=True)

        self.is_fitted: bool = False
        self.feature_names_: List[str] = []

    def fit(self, raw_queries: Union[List[str], pd.Series, np.ndarray]):
        """Fits vocabulary and preprocessing components ONLY on training queries."""
        # 1. Normalize training texts
        normalized_texts = [
            self.normalizer.normalize(q).normalized_input for q in raw_queries
        ]

        # 2. Fit TF-IDF transformer on normalized training texts
        self.tfidf_transformer.fit(normalized_texts)

        # 3. Fit numerical feature extractor (stateless but sets feature names)
        self.feature_extractor.fit(normalized_texts)

        # 4. Record ordered feature names
        tfidf_names = self.tfidf_transformer.get_feature_names_out()
        num_names = self.feature_extractor.get_feature_names_out()
        self.feature_names_ = tfidf_names + num_names
        self.is_fitted = True

        return self

    def transform(
        self, raw_queries: Union[List[str], pd.Series, np.ndarray]
    ) -> sparse.csr_matrix:
        """Transforms raw queries into a combined sparse feature matrix."""
        if not self.is_fitted:
            raise RuntimeError(
                "SQLShieldPreprocessingPipeline must be fitted before transforming."
            )

        if isinstance(raw_queries, pd.Series):
            raw_list = [str(q) for q in raw_queries.tolist()]
        elif isinstance(raw_queries, np.ndarray):
            raw_list = [str(q) for q in raw_queries.flatten().tolist()]
        elif isinstance(raw_queries, list):
            raw_list = [str(q) for q in raw_queries]
        else:
            raw_list = [str(q) for q in list(raw_queries)]

        # 1. Normalize
        normalized_texts = [
            self.normalizer.normalize(q).normalized_input for q in raw_list
        ]

        # 2. Transform TF-IDF on normalized text
        tfidf_sparse = self.tfidf_transformer.transform(normalized_texts)

        # 3. Extract numerical & structural features (preserving original obfuscation markers)
        num_sparse = self.feature_extractor.transform(normalized_texts, original_X=raw_list)

        # 4. Stack horizontally while preserving sparse CSR format
        combined_matrix = sparse.hstack([tfidf_sparse, num_sparse], format="csr")

        return combined_matrix

    def fit_transform(
        self, raw_queries: Union[List[str], pd.Series, np.ndarray]
    ) -> sparse.csr_matrix:
        """Fits on training queries and returns the transformed sparse matrix."""
        return self.fit(raw_queries).transform(raw_queries)

    def process_single(self, text: str) -> sparse.csr_matrix:
        """Transforms a single query string for inference."""
        return self.transform([text])

    def save(self, destination_dir: Optional[str] = None):
        """Serializes fitted pipeline components and feature metadata to disk."""
        if not self.is_fitted:
            raise RuntimeError("Cannot save an unfitted pipeline.")

        dest = destination_dir or self.config.artifacts_preprocessing_dir
        os.makedirs(dest, exist_ok=True)

        # Save main pipeline object
        pipeline_path = os.path.join(dest, "fitted_pipeline.joblib")
        joblib.dump(self, pipeline_path)

        # Save individual vectorizers for modular reuse
        joblib.dump(
            self.tfidf_transformer.word_vectorizer_,
            os.path.join(dest, "word_tfidf_vectorizer.joblib"),
        )
        joblib.dump(
            self.tfidf_transformer.char_vectorizer_,
            os.path.join(dest, "char_tfidf_vectorizer.joblib"),
        )
        joblib.dump(
            self.feature_extractor,
            os.path.join(dest, "feature_extractor.joblib"),
        )

        # Save feature metadata JSON
        metadata = {
            "total_features": len(self.feature_names_),
            "word_tfidf_features": len(self.tfidf_transformer.word_feature_names_),
            "char_tfidf_features": len(self.tfidf_transformer.char_feature_names_),
            "numerical_structural_features": len(self.feature_extractor.feature_names_),
            "feature_names": self.feature_names_,
        }
        with open(os.path.join(dest, "feature_metadata.json"), "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

        # Save configuration JSON
        config_dict = {
            "max_url_decode_depth": self.config.max_url_decode_depth,
            "decode_hex_literals": self.config.decode_hex_literals,
            "normalize_whitespace": self.config.normalize_whitespace,
            "word_ngram_range": list(self.config.word_ngram_range),
            "word_max_features": self.config.word_max_features,
            "word_min_df": self.config.word_min_df,
            "word_token_pattern": self.config.word_token_pattern,
            "char_ngram_range": list(self.config.char_ngram_range),
            "char_max_features": self.config.char_max_features,
            "char_min_df": self.config.char_min_df,
            "train_ratio": self.config.train_ratio,
            "val_ratio": self.config.val_ratio,
            "test_ratio": self.config.test_ratio,
            "random_seed": self.config.random_seed,
        }
        with open(
            os.path.join(self.config.config_dir, "preprocessing_config.json"),
            "w",
            encoding="utf-8",
        ) as f:
            json.dump(config_dict, f, indent=2)

    @classmethod
    def load(cls, artifacts_dir: Optional[str] = None) -> "SQLShieldPreprocessingPipeline":
        """Loads a serialized pipeline from disk."""
        target_dir = artifacts_dir or default_config.artifacts_preprocessing_dir
        pipeline_path = os.path.join(target_dir, "fitted_pipeline.joblib")
        if not os.path.exists(pipeline_path):
            raise FileNotFoundError(f"Pipeline artifact not found at {pipeline_path}")
        return joblib.load(pipeline_path)
