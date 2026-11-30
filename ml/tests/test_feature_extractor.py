"""Unit tests for SQLShield Numerical & Structural Feature Extractor."""

import pytest
import numpy as np
from ml.src.preprocessing.feature_extractor import SQLFeatureExtractor


@pytest.fixture
def extractor():
    return SQLFeatureExtractor(return_sparse=False)


def test_feature_count_and_names(extractor):
    """Verifies that the extractor outputs exactly 52 named features."""
    names = extractor.get_feature_names_out()
    assert len(names) == 52
    assert "char_length" in names
    assert "shannon_entropy" in names
    assert "kw_select_count" in names
    assert "count_single_quote" in names
    assert "count_comment_markers" in names


def test_empty_input_handling(extractor):
    """Verifies safe handling of empty and None text inputs without division by zero."""
    feats_empty = extractor.extract_features_single("")
    assert len(feats_empty) == 52
    assert all(f == 0.0 for f in feats_empty)

    mat = extractor.transform(["", None, "   "])
    assert mat.shape == (3, 52)
    assert not np.isnan(mat).any()


def test_shannon_entropy(extractor):
    """Verifies entropy calculation properties."""
    # Single character has zero entropy
    assert extractor.calculate_shannon_entropy("aaaaaa") == 0.0
    # Two equally likely characters has entropy of 1.0 bit
    assert round(extractor.calculate_shannon_entropy("abababab"), 4) == 1.0000
    # Higher diversity has higher entropy
    assert extractor.calculate_shannon_entropy("abcdefgh") > 2.0


def test_sql_keyword_counting(extractor):
    """Verifies that keywords are detected with word boundary checks."""
    query = "SELECT username FROM users WHERE id = 1 UNION SELECT password FROM admin"
    feats = extractor.extract_features_single(query)
    names = extractor.get_feature_names_out()
    feat_dict = dict(zip(names, feats))

    assert feat_dict["kw_select_count"] == 2.0
    assert feat_dict["kw_from_count"] == 2.0
    assert feat_dict["kw_where_count"] == 1.0
    assert feat_dict["kw_union_count"] == 1.0
    assert feat_dict["kw_drop_count"] == 0.0


def test_structural_delimiters(extractor):
    """Verifies structural delimiter and operator tracking."""
    payload = "1' OR '1'='1' --"
    feats = extractor.extract_features_single(payload)
    feat_dict = dict(zip(extractor.get_feature_names_out(), feats))

    assert feat_dict["count_single_quote"] == 5.0
    assert feat_dict["count_equals"] == 1.0
    assert feat_dict["count_comment_markers"] >= 1.0
    assert feat_dict["quote_parity"] == 1.0  # 5 quotes is odd -> parity is 1.0
