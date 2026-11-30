"""SQLShield TF-IDF Vectorizer Module.

Implements dual word-level (n-grams 1-2) with SQL operator token preservation
and character-level (n-grams 3-5) TF-IDF feature extraction with sparse matrix combination.
"""

from typing import List, Tuple, Optional, Union
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer

from ml.src.config import PreprocessingConfig, default_config


class DualTFIDFTransformer(BaseEstimator, TransformerMixin):
    """Combines SQL-aware word n-grams and character n-grams into a sparse matrix."""

    def __init__(
        self,
        word_ngram_range: Tuple[int, int] = (1, 2),
        word_max_features: int = 5000,
        word_min_df: int = 2,
        word_token_pattern: Optional[str] = None,
        char_ngram_range: Tuple[int, int] = (3, 5),
        char_max_features: int = 10000,
        char_min_df: int = 5,
        sublinear_tf: bool = True,
    ):
        self.word_ngram_range = word_ngram_range
        self.word_max_features = word_max_features
        self.word_min_df = word_min_df
        self.word_token_pattern = (
            word_token_pattern or default_config.word_token_pattern
        )
        self.char_ngram_range = char_ngram_range
        self.char_max_features = char_max_features
        self.char_min_df = char_min_df
        self.sublinear_tf = sublinear_tf

        # Word-level TF-IDF vectorizer (with custom SQL token preservation)
        self.word_vectorizer_ = TfidfVectorizer(
            ngram_range=self.word_ngram_range,
            max_features=self.word_max_features,
            min_df=self.word_min_df,
            token_pattern=self.word_token_pattern,
            sublinear_tf=self.sublinear_tf,
            lowercase=True,
        )

        # Character-level TF-IDF vectorizer (captures sub-word syntactic variations)
        self.char_vectorizer_ = TfidfVectorizer(
            analyzer="char",
            ngram_range=self.char_ngram_range,
            max_features=self.char_max_features,
            min_df=self.char_min_df,
            sublinear_tf=self.sublinear_tf,
            lowercase=True,
        )

        self.is_fitted_: bool = False
        self.word_feature_names_: List[str] = []
        self.char_feature_names_: List[str] = []

    def fit(self, X: Union[List[str], np.ndarray, pd.Series], y=None):
        """Fits both word and character vectorizers strictly on training data."""
        clean_texts = [str(x) if x is not None else "" for x in X]
        n_docs = len(clean_texts)

        # Adapt min_df if corpus is small (e.g. in unit tests or mini-batches)
        if n_docs < 50:
            effective_char_min_df = 1
            effective_word_min_df = 1
        else:
            effective_char_min_df = self.char_min_df
            effective_word_min_df = self.word_min_df

        self.char_vectorizer_.min_df = effective_char_min_df
        self.word_vectorizer_.min_df = effective_word_min_df

        self.word_vectorizer_.fit(clean_texts)
        self.char_vectorizer_.fit(clean_texts)

        self.word_feature_names_ = [
            f"w_{name}" for name in self.word_vectorizer_.get_feature_names_out()
        ]
        self.char_feature_names_ = [
            f"c_{name}" for name in self.char_vectorizer_.get_feature_names_out()
        ]
        self.is_fitted_ = True
        return self

    def transform(self, X: Union[List[str], np.ndarray, pd.Series]) -> sparse.csr_matrix:
        """Transforms text corpus into combined sparse TF-IDF matrix."""
        if not self.is_fitted_:
            raise RuntimeError("DualTFIDFTransformer must be fitted before transforming.")

        clean_texts = [str(x) if x is not None else "" for x in X]

        word_matrix = self.word_vectorizer_.transform(clean_texts)
        char_matrix = self.char_vectorizer_.transform(clean_texts)

        # Combine sparse matrices along feature columns
        combined_sparse = sparse.hstack([word_matrix, char_matrix], format="csr")
        return combined_sparse

    def get_feature_names_out(self, input_features=None) -> List[str]:
        """Returns the full list of combined feature names."""
        if not self.is_fitted_:
            raise RuntimeError("DualTFIDFTransformer must be fitted first.")
        return self.word_feature_names_ + self.char_feature_names_

    @property
    def total_features(self) -> int:
        return len(self.word_feature_names_) + len(self.char_feature_names_)
