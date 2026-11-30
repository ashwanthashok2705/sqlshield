"""Tests for hybrid evaluation metrics and comparison calculations."""

import pytest

from ml.src.hybrid.hybrid_engine import HybridDetectionEngine
from ml.src.hybrid.risk_result import Decision


def test_hybrid_evaluation_metrics_logic():
    """Verify calculation of accuracy, precision, recall, F1, specificity, FPR, and balanced accuracy."""
    # Sample predictions and ground truth
    # tp=4, fp=1, tn=4, fn=1 -> total=10
    tp, fp, tn, fn = 4, 1, 4, 1
    total = tp + fp + tn + fn

    accuracy = (tp + tn) / total
    precision = tp / (tp + fp)
    recall = tp / (tp + fn)
    f1 = 2 * precision * recall / (precision + recall)
    specificity = tn / (tn + fp)
    fpr = fp / (fp + tn)
    fnr = fn / (fn + tp)
    balanced_acc = (recall + specificity) / 2.0

    assert accuracy == pytest.approx(0.80)
    assert precision == pytest.approx(0.80)
    assert recall == pytest.approx(0.80)
    assert f1 == pytest.approx(0.80)
    assert specificity == pytest.approx(0.80)
    assert fpr == pytest.approx(0.20)
    assert fnr == pytest.approx(0.20)
    assert balanced_acc == pytest.approx(0.80)


def test_hybrid_evaluation_on_archetype_sample():
    """Verify hybrid engine evaluation on a mixed sample of known benign and attack queries."""
    engine = HybridDetectionEngine()

    test_samples = [
        # (query, ground_truth: 1=malicious, 0=benign)
        ("SELECT id, name FROM users WHERE id = 42;", 0),
        ("SELECT * FROM items WHERE category = 'books' AND in_stock = 1;", 0),
        ("INSERT INTO audit (action) VALUES ('login');", 0),
        ("UPDATE accounts SET status = 'active' WHERE id = 1;", 0),
        ("SELECT count(*) FROM orders;", 0),
        ("SELECT * FROM users WHERE user = 'admin' OR 1=1 --", 1),
        ("1' UNION SELECT null, username, password FROM users --", 1),
        ("; DROP TABLE customers; --", 1),
        ("SELECT * FROM products WHERE id = 1 AND SLEEP(5);", 1),
        ("admin' --", 1),
    ]

    queries = [q for q, _ in test_samples]
    y_true = [y for _, y in test_samples]

    results = engine.analyze_batch(queries)
    assert len(results) == len(test_samples)

    # All benign must not be blocked
    for i in range(5):
        assert results[i].is_blocked is False
        assert results[i].decision in [Decision.ALLOW, Decision.MONITOR]

    # All malicious must be blocked
    for i in range(5, 10):
        assert results[i].is_blocked is True
        assert results[i].decision == Decision.BLOCK
