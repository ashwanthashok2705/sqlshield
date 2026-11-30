from types import SimpleNamespace as NS

import pytest

from ml.evaluation.adapters import HybridAdapter, Identity
from ml.evaluation.curation import candidate_on_protected_selection, propose_curation
from ml.evaluation.data import Dataset, EvaluationError, Sample
from ml.evaluation.metrics import select_threshold, threshold_sweep


def test_curation_quarantines_conflicts_without_relabeling_or_mutation():
    rows = [
        Sample("a", "conflict", 0),
        Sample("b", "conflict", 1),
        Sample("c", "duplicate", 1),
        Sample("d", "duplicate", 1),
        Sample("e", "valid", 0),
        Sample("f", "", 0),
        Sample("g", "missing", None),
    ]
    dataset = Dataset("fixture", "0" * 64, rows)
    proposal, summary = propose_curation(dataset)
    assert len(dataset.samples) == 7
    assert len(proposal.samples) == 2
    assert summary["quarantine_or_deduplicate"] == {
        "conflicting_exact_labels": 2,
        "duplicate": 1,
        "empty": 1,
        "invalid_label": 1,
    }
    assert not summary["applied_to_repository"] and not summary["performance_improvement_claimed"]


def test_threshold_selection_refuses_final_test_overlap():
    selection = Dataset("selection", "a" * 64, [Sample("s1", "unique benign", 0), Sample("s2", "SELECT 1", 1)])
    protected = Dataset("final", "b" * 64, [Sample("t1", "select%201", 1), Sample("t2", "different benign", 0)])
    with pytest.raises(EvaluationError):
        candidate_on_protected_selection(selection, protected, [0.1, 0.8], max_fpr=0)
    protected.samples[0] = Sample("t1", "independent malicious", 1)
    assert (
        candidate_on_protected_selection(selection, protected, [0.1, 0.8], max_fpr=0)["production_change_authorized"]
        is False
    )
    with pytest.raises(EvaluationError):
        candidate_on_protected_selection(selection, Dataset("empty", "c" * 64, []), [0.1, 0.8], max_fpr=0)


def test_no_candidate_when_constraints_cannot_be_met():
    rows = threshold_sweep([0, 1], [0.8, 0.2], [0.1, 0.5, 0.9])
    assert select_threshold(rows, data_role="validation", max_fpr=0, minimum_recall=0.9) is None


@pytest.mark.parametrize("change", ["warnings", "ml", "rules", "anomaly", "decision"])
def test_hybrid_failures_not_valid_classifications(change):
    result = NS(
        ml_result=NS(status="available", malicious_probability=0.9),
        rule_result=NS(status="available", matched_rule_ids=[]),
        decision="BLOCK",
        hybrid_risk_score=90.0,
        degraded_mode=False,
        warnings=[],
        anomaly_result=None,
    )
    if change == "warnings":
        result.warnings = ["SYNTHETIC_PRIVATE"]
    elif change == "ml":
        result.ml_result.status = "unavailable"
    elif change == "rules":
        result.rule_result.status = "error"
    elif change == "anomaly":
        result.anomaly_result = NS(status="error")
    elif change == "decision":
        result.decision = "UNKNOWN"
    adapter = HybridAdapter(
        NS(analyze=lambda **kw: result), Identity("hybrid_fixture", "FIXTURE"), classification_risk_threshold=40
    )
    prediction = adapter.predict("input")
    assert not prediction.healthy and prediction.label is None


def test_hybrid_decision_and_probability_classification_are_distinct():
    result = NS(
        ml_result=NS(status="available", malicious_probability=0.3),
        rule_result=NS(status="available", matched_rule_ids=[]),
        decision="MONITOR",
        hybrid_risk_score=30.0,
        degraded_mode=False,
        warnings=[],
        anomaly_result=None,
    )
    obj = NS(analyze=lambda **kw: result)
    assert HybridAdapter(obj, Identity("fixture", "FIXTURE")).predict("input").label is None
    value = HybridAdapter(obj, Identity("fixture", "FIXTURE"), classification_risk_threshold=40).predict("input")
    assert value.label == 0 and value.decision == "MONITOR" and value.probability == 0.3
