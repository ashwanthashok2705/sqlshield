"""Unit tests for SQLShield Text Normalizer."""

import pytest
from ml.src.preprocessing.text_normalizer import TextNormalizer, TextNormalizerTransformer


@pytest.fixture
def normalizer():
    return TextNormalizer(max_url_decode_depth=3, decode_hex=True, normalize_whitespace=True)


def test_missing_and_empty_inputs(normalizer):
    """Verifies that None, NaN, and empty strings are handled safely."""
    assert normalizer.normalize(None).normalized_input == ""
    assert normalizer.normalize("").normalized_input == ""
    assert normalizer.normalize("   ").normalized_input == ""
    assert normalizer.normalize(float("nan")).normalized_input == ""


def test_url_decoding(normalizer):
    """Verifies bounded single and double URL decoding."""
    # Single encoding: %27 -> '
    res1 = normalizer.normalize("admin%27%20OR%201=1--")
    assert res1.normalized_input == "admin' OR 1=1--"
    assert res1.was_url_decoded is True

    # Double encoding: %2527 -> %27 -> '
    res2 = normalizer.normalize("SELECT%2520*%2520FROM%2520users")
    assert res2.normalized_input == "SELECT * FROM users"
    assert res2.was_url_decoded is True


def test_hex_literal_decoding(normalizer):
    """Verifies that printable ASCII hex literals are unescaped safely."""
    # '0x7171706a71' represents ASCII 'qqpjq'
    res = normalizer.normalize("SELECT CONCAT(0x7171706a71, 'test')")
    assert "qqpjq" in res.normalized_input
    assert res.was_hex_decoded is True

    # Non-printable hex should NOT be unescaped
    non_printable = "SELECT 0x01020304"
    res_np = normalizer.normalize(non_printable)
    assert "0x01020304" in res_np.normalized_input


def test_sql_operator_preservation(normalizer):
    """Verifies that SQL operators and delimiters are strictly preserved."""
    sample = "SELECT * FROM users WHERE id = 1 AND 1=1; DROP TABLE logs; -- /* comment */ # inline"
    res = normalizer.normalize(sample)

    for symbol in ["=", ";", "--", "/*", "*/", "#", "*", "'"]:
        if symbol == "'":
            continue
        assert symbol in res.normalized_input, f"Symbol '{symbol}' was unexpectedly removed!"


def test_whitespace_normalization(normalizer):
    """Verifies that repeated spaces, tabs, and newlines are collapsed."""
    sample = "SELECT   *\n\nFROM\t\tusers   WHERE   id   =   1"
    res = normalizer.normalize(sample)
    assert res.normalized_input == "SELECT * FROM users WHERE id = 1"


def test_transformer_wrapper():
    """Verifies Scikit-learn transformer compatibility."""
    transformer = TextNormalizerTransformer()
    inputs = ["admin%27--", "SELECT 1", ""]
    outputs = transformer.fit_transform(inputs)
    assert len(outputs) == 3
    assert outputs[0] == "admin'--"
    assert outputs[1] == "SELECT 1"
    assert outputs[2] == ""
