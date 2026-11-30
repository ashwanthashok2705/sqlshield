"""Binary SQLi metrics: positive=1, undefined values are None with reasons."""

import math
from collections import Counter

from ml.evaluation.data import EvaluationError


def binary(values: list[int]) -> None:
    if any(type(v) is not int or v not in (0, 1) for v in values):
        raise EvaluationError("Binary labels and predictions must be integer 0 or 1.")


def scores_valid(scores: list[float], n: int, *, upper: float = 1.0) -> None:
    if len(scores) != n or any(
        type(v) not in (int, float) or not math.isfinite(v) or not 0 <= v <= upper for v in scores
    ):
        raise EvaluationError("Scores must be aligned finite numbers within the documented range.")


def wilson(successes: int, total: int) -> list[float] | None:
    if not total:
        return None
    z = 1.959963984540054
    p = successes / total
    center = (p + z * z / (2 * total)) / (1 + z * z / total)
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return [max(0.0, center - half), min(1.0, center + half)]


def classification(y: list[int], predicted: list[int], scores: list[float] | None = None) -> dict:
    binary(y)
    binary(predicted)
    if len(y) != len(predicted):
        raise EvaluationError("Labels and predictions must align.")
    if scores is not None:
        scores_valid(scores, len(y))
    tp = sum(a == 1 and b == 1 for a, b in zip(y, predicted, strict=True))
    tn = sum(a == 0 and b == 0 for a, b in zip(y, predicted, strict=True))
    fp = sum(a == 0 and b == 1 for a, b in zip(y, predicted, strict=True))
    fn = sum(a == 1 and b == 0 for a, b in zip(y, predicted, strict=True))
    reasons = {}

    def ratio(name, numerator, denominator):
        if not denominator:
            reasons[name] = "zero_denominator"
            return None
        return numerator / denominator

    n = len(y)
    accuracy = ratio("accuracy", tp + tn, n)
    precision = ratio("precision", tp, tp + fp)
    recall = ratio("recall", tp, tp + fn)
    specificity = ratio("specificity", tn, tn + fp)
    f1 = ratio("f1", 2 * tp, 2 * tp + fp + fn)
    negative_f1 = ratio("negative_f1", 2 * tn, 2 * tn + fp + fn)
    roc, ap = None, None
    if not n or not tp + fn or not tn + fp:
        reasons["roc_auc"] = reasons["pr_auc_average_precision"] = "requires_both_classes"
    elif scores is None:
        reasons["roc_auc"] = reasons["pr_auc_average_precision"] = "scores_not_available"
    else:
        groups = {}
        for truth, score in zip(y, scores, strict=True):
            group = groups.setdefault(score, Counter())
            group[truth] += 1
        lower_negatives, concordance = 0, 0.0
        for score in sorted(groups):
            g = groups[score]
            concordance += g[1] * (lower_negatives + 0.5 * g[0])
            lower_negatives += g[0]
        roc = concordance / ((tp + fn) * (tn + fp))
        cumulative_tp, cumulative_fp, ap = 0, 0, 0.0
        for score in sorted(groups, reverse=True):
            g = groups[score]
            cumulative_tp += g[1]
            cumulative_fp += g[0]
            ap += g[1] / (tp + fn) * cumulative_tp / (cumulative_tp + cumulative_fp)
    macro = (f1 + negative_f1) / 2 if f1 is not None and negative_f1 is not None else None
    weighted = ((f1 or 0) * (tp + fn) + (negative_f1 or 0) * (tn + fp)) / n if n else None
    balanced = (recall + specificity) / 2 if recall is not None and specificity is not None else None
    if macro is None:
        reasons["macro_f1"] = "undefined_class_f1"
    if balanced is None:
        reasons["balanced_accuracy"] = "requires_both_classes"
    return {
        "positive_label": 1,
        "positive_meaning": "SQL_INJECTION",
        "samples": n,
        "positive_samples": tp + fn,
        "negative_samples": tn + fp,
        "prevalence": ratio("prevalence", tp + fn, n),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "confusion_matrix_actual_rows_predicted_columns_0_1": [[tn, fp], [fn, tp]],
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "macro_f1": macro,
        "weighted_f1": weighted,
        "specificity": specificity,
        "balanced_accuracy": balanced,
        "false_positive_rate": ratio("false_positive_rate", fp, fp + tn),
        "false_negative_rate": ratio("false_negative_rate", fn, fn + tp),
        "roc_auc": roc,
        "pr_auc_average_precision": ap,
        "undefined_reasons": reasons,
        "wilson_95": {"accuracy": wilson(tp + tn, n), "recall": wilson(tp, tp + fn), "fpr": wilson(fp, fp + tn)},
    }


def calibration(y: list[int], scores: list[float], *, bins: int = 10) -> dict:
    binary(y)
    scores_valid(scores, len(y))
    if type(bins) is not int or not 1 <= bins <= 100:
        raise EvaluationError("Invalid calibration bin count.")
    buckets = [[] for _ in range(bins)]
    for truth, score in zip(y, scores, strict=True):
        buckets[min(int(score * bins), bins - 1)].append((truth, score))
    rows, ece = [], 0.0
    for index, group in enumerate(buckets):
        mean = sum(p for _, p in group) / len(group) if group else None
        frequency = sum(a for a, _ in group) / len(group) if group else None
        if group:
            ece += len(group) / len(y) * abs(mean - frequency)
        rows.append(
            {
                "lower": index / bins,
                "upper": (index + 1) / bins,
                "count": len(group),
                "mean_probability": mean,
                "positive_frequency": frequency,
            }
        )
    return {
        "samples": len(y),
        "brier_score": sum((p - a) ** 2 for a, p in zip(y, scores, strict=True)) / len(y) if y else None,
        "expected_calibration_error": ece if y else None,
        "bins": rows,
        "interpretation": "equal_width_bins; descriptive; no recalibration fitted",
    }


def threshold_sweep(y: list[int], scores: list[float], thresholds: list[float], *, scale: float = 1.0) -> list[dict]:
    if type(scale) not in (float, int) or not math.isfinite(scale) or scale not in (1, 100):
        raise EvaluationError("Use probability scale 1 or analysis-only risk scale 100.")
    binary(y)
    scores_valid(scores, len(y), upper=scale)
    scores_valid(thresholds, len(thresholds), upper=scale)
    return [
        {"threshold": t, "scale": scale, "metrics": classification(y, [int(p >= t) for p in scores])}
        for t in sorted(set(thresholds))
    ]


def select_threshold(
    rows: list[dict],
    *,
    data_role: str,
    max_fpr: float,
    false_negative_cost: float = 10,
    false_positive_cost: float = 1,
    minimum_recall: float = 0.0,
) -> dict | None:
    if data_role not in {"threshold_selection", "validation"}:
        raise EvaluationError("Threshold selection is forbidden on calibration or final-test data.")
    scores_valid([max_fpr], 1)
    scores_valid([minimum_recall], 1)
    if any(
        type(c) not in (int, float) or not math.isfinite(c) or c < 0 for c in (false_negative_cost, false_positive_cost)
    ):
        raise EvaluationError("Threshold costs must be finite and nonnegative.")
    eligible = [
        r
        for r in rows
        if r["metrics"]["positive_samples"] > 0
        and r["metrics"]["negative_samples"] > 0
        and r["metrics"]["false_positive_rate"] is not None
        and r["metrics"]["false_positive_rate"] <= max_fpr
        and r["metrics"]["recall"] >= minimum_recall
    ]
    if not eligible:
        return None
    result = min(
        eligible,
        key=lambda r: (
            false_negative_cost * r["metrics"]["fn"] + false_positive_cost * r["metrics"]["fp"],
            r["threshold"],
        ),
    )
    return {
        "candidate": result["threshold"],
        "data_role": data_role,
        "max_fpr": max_fpr,
        "minimum_recall": minimum_recall,
        "costs": {"false_negative": false_negative_cost, "false_positive": false_positive_cost},
        "production_change_authorized": False,
    }
