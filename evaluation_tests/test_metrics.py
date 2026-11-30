import math

import pytest

from ml.evaluation.data import EvaluationError
from ml.evaluation.metrics import calibration, classification, select_threshold, threshold_sweep


def test_known_confusion_auc_and_ap():
    result = classification([0, 0, 1, 1], [0, 1, 0, 1], [0.1, 0.4, 0.35, 0.8])
    assert result["confusion_matrix_actual_rows_predicted_columns_0_1"] == [[1, 1], [1, 1]]
    for name in (
        "accuracy",
        "precision",
        "recall",
        "f1",
        "macro_f1",
        "weighted_f1",
        "balanced_accuracy",
        "specificity",
    ):
        assert result[name] == 0.5
    assert result["roc_auc"] == 0.75
    assert result["pr_auc_average_precision"] == pytest.approx(5 / 6)
    assert result["prevalence"] == 0.5
    assert result["wilson_95"]["accuracy"][0] < 0.5 < result["wilson_95"]["accuracy"][1]


@pytest.mark.parametrize(
    "y,p,expected",
    [
        ([0, 1], [0, 1], (1, 1, 0, 0, 1.0)),
        ([0, 0], [1, 1], (0, 0, 2, 0, 0.0)),
        ([1, 1], [0, 0], (0, 0, 0, 2, 0.0)),
        ([0] * 9 + [1], [0] * 10, (0, 9, 0, 1, 0.9)),
    ],
)
def test_classification_cases(y, p, expected):
    result = classification(y, p)
    assert tuple(result[k] for k in ("tp", "tn", "fp", "fn", "accuracy")) == expected


@pytest.mark.parametrize("labels", [[], [0], [1], [0, 0], [1, 1]])
def test_no_fabricated_single_class_auc(labels):
    result = classification(labels, labels, [float(x) for x in labels])
    assert result["roc_auc"] is None and result["pr_auc_average_precision"] is None
    assert result["balanced_accuracy"] is None
    if not labels:
        assert result["accuracy"] is None and result["prevalence"] is None
        assert result["weighted_f1"] is None


def test_undefined_precision_and_missing_scores():
    result = classification([0, 1], [0, 0])
    assert result["precision"] is None and result["f1"] == 0
    assert result["recall"] == 0
    assert result["roc_auc"] is None
    assert result["undefined_reasons"]["roc_auc"] == "scores_not_available"


@pytest.mark.parametrize(
    "y,p,scores",
    [
        (["private"], [0], None),
        ([None], [0], None),
        ([True], [0], None),
        ([2], [0], None),
        ([0], [False], None),
        ([0], [], None),
        ([0], [0], []),
        ([0], [0], [-0.1]),
        ([0], [0], [1.1]),
        ([0], [0], [math.nan]),
        ([0], [0], [math.inf]),
        ([0], [0], ["SYNTHETIC_PRIVATE"]),
    ],
)
def test_invalid_values_fail_explicitly(y, p, scores):
    with pytest.raises(EvaluationError) as caught:
        classification(y, p, scores)
    assert "SYNTHETIC_PRIVATE" not in str(caught.value)


def test_tied_scores_are_ranked_as_ties():
    result = classification([0, 1, 0, 1], [0, 0, 0, 0], [0.5] * 4)
    assert result["roc_auc"] == 0.5
    assert result["pr_auc_average_precision"] == 0.5


def test_calibration_known_values_and_endpoints():
    result = calibration([0, 0, 1, 1], [0.1, 0.4, 0.35, 0.8], bins=2)
    assert result["brier_score"] == pytest.approx(0.158125)
    assert result["expected_calibration_error"] == pytest.approx(0.0875)
    exact = calibration([0, 1], [0, 1])
    assert exact["brier_score"] == exact["expected_calibration_error"] == 0
    assert exact["bins"][0]["count"] == exact["bins"][-1]["count"] == 1
    assert exact["bins"][1]["mean_probability"] is None
    assert calibration([], [])["brier_score"] is None


@pytest.mark.parametrize("bins", [0, 101, True, 1.5])
def test_bad_calibration_bins(bins):
    with pytest.raises(EvaluationError):
        calibration([0], [0.5], bins=bins)


def test_thresholds_are_inclusive_and_no_final_test_selection():
    rows = threshold_sweep([0, 1], [0.21, 0.8], [0.21, 0.5])
    assert rows[0]["metrics"]["fp"] == 1
    assert rows[1]["metrics"]["fp"] == 0
    result = select_threshold(rows, data_role="threshold_selection", max_fpr=0)
    assert result["candidate"] == 0.5 and result["production_change_authorized"] is False
    for role in ("final_test", "train", "calibration", "private"):
        with pytest.raises(EvaluationError):
            select_threshold(rows, data_role=role, max_fpr=0.1)
    assert select_threshold(threshold_sweep([0], [0.1], [0.5]), data_role="validation", max_fpr=0) is None


@pytest.mark.parametrize("scale", [0, 2, math.nan, math.inf, "private"])
def test_bad_sweep_scales(scale):
    with pytest.raises(EvaluationError):
        threshold_sweep([0], [0.5], [0.5], scale=scale)
