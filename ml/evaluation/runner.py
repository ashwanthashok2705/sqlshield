"""Safe projected diagnostics and separated fixture/source/real measurements."""

from collections import Counter, defaultdict

from ml.evaluation.adapters import ComponentAdapter, RealEvaluationPermission
from ml.evaluation.data import Dataset, EvaluationError, audit, digest
from ml.evaluation.metrics import calibration, classification, threshold_sweep


def evaluate(
    dataset: Dataset, adapter: ComponentAdapter, *, permission: RealEvaluationPermission | None = None
) -> dict:
    adapter.require_permission(permission)
    if (
        dataset.kind != "text"
        or not dataset.complete
        or any(dataset.issues.values())
        or audit(dataset)["conflicting_exact_groups"]
    ):
        raise EvaluationError("Evaluation requires complete text data without conflicting exact labels.")
    if len({s.sample_id for s in dataset.samples}) != len(dataset.samples):
        raise EvaluationError("Duplicate sample identifiers.")
    if any(type(s.label) is not int or s.label not in (0, 1) for s in dataset.samples):
        raise EvaluationError("Invalid or missing evaluation labels cannot be converted to benign.")
    observations = [(s, adapter.predict(s.text, permission=permission)) for s in dataset.samples]
    public_ids = {
        s.sample_id: "sample_" + digest(dataset.sha256 + ":" + str(i))[:20] for i, s in enumerate(dataset.samples)
    }
    valid = [(s, p) for s, p in observations if p.healthy and p.label is not None]
    scoring = [(s, p) for s, p in valid if p.probability is not None]
    y, predicted = [s.label for s, p in valid], [p.label for s, p in valid]
    probability = [p.probability for s, p in scoring] if len(scoring) == len(valid) else None
    rank_scores = [
        p.risk_score / 100
        if p.risk_score is not None
        else (p.anomaly_score if p.anomaly_score is not None else p.probability)
        for _, p in valid
    ]
    metrics = classification(y, predicted, rank_scores if all(v is not None for v in rank_scores) else None)
    errors = []
    patterns = {"false_positive": Counter(), "false_negative": Counter()}
    for sample, prediction in valid:
        if sample.label == prediction.label:
            continue
        error = "false_positive" if prediction.label else "false_negative"
        # Categories originate in controlled corpus/config, not raw dataset content.
        category = sample.category if sample.category in CATEGORIES else "unclassified"
        patterns[error][category] += 1
        if len(errors) < 100:
            errors.append(
                {
                    "sample_id": public_ids[sample.sample_id],
                    "expected": sample.label,
                    "predicted": prediction.label,
                    "risk_score": prediction.risk_score,
                    "decision": prediction.decision,
                    "rule_ids": list(prediction.rule_ids),
                    "model_probability": prediction.probability,
                    "anomaly_score": prediction.anomaly_score,
                    "category": category,
                    "error_category": error,
                }
            )
    rules = defaultdict(Counter)
    decisions, enforcement = Counter(), Counter()
    anomaly_scores = []
    for sample, prediction in observations:
        for rule in prediction.rule_ids:
            rules[rule]["triggers"] += 1
            rules[rule]["malicious" if sample.label else "benign"] += 1
        if prediction.decision is not None:
            decisions[prediction.decision] += 1
            permitted = prediction.healthy and prediction.decision in {"ALLOW", "MONITOR"}
            enforcement[("malicious_" if sample.label else "benign_") + ("permitted" if permitted else "denied")] += 1
        if prediction.anomaly_score is not None:
            anomaly_scores.append(prediction.anomaly_score)
    if adapter.identity.evidence == "TRUSTED_REAL" and permission is None:
        raise EvaluationError("Real evaluation permission is required even for empty datasets.")
    return {
        "component": adapter.identity.name,
        "dbms_context": getattr(adapter, "dbms_context", None),
        "evidence": adapter.identity.evidence,
        "artifact_trust": adapter.identity.artifact_trust,
        "dataset_id": dataset.dataset_id,
        "dataset_sha256": dataset.sha256,
        "attempted": len(observations),
        "dataset_rows_seen": dataset.rows_seen,
        "classified": len(valid),
        "unclassified_or_failed": len(observations) - len(valid),
        "failure_counts": dict(Counter(p.failure for s, p in observations if p.failure)),
        "metrics_valid_predictions_only": metrics,
        "error_analysis": errors,
        "error_analysis_limit": 100,
        "error_categories": {k: dict(v) for k, v in patterns.items()},
        "rule_statistics": {
            k: {**dict(v), "precision": v["malicious"] / v["triggers"]} for k, v in sorted(rules.items())
        },
        "multi_rule_samples": sum(len(p.rule_ids) > 1 for _, p in observations),
        "decision_distribution": dict(decisions),
        "enforcement_counts_not_classification": dict(enforcement),
        "calibration": calibration(y, probability)
        if probability is not None
        else {"status": "NOT_MEASURED", "reason": "probabilities_missing_or_partial"},
        "probability_threshold_sweep_descriptive_only": threshold_sweep(
            y, probability, [0, 0.1, 0.21, 0.4, 0.5, 0.7, 0.9, 1]
        )
        if probability is not None
        else [],
        "analysis_only_hybrid_risk_threshold": getattr(adapter, "classification_risk_threshold", None),
        "ranking_score_source": "hybrid_risk_then_anomaly_score_then_ml_probability",
        "calibration_score_source": "supervised_ml_probability_only",
        "anomaly_distribution": {
            "count": len(anomaly_scores),
            "min": min(anomaly_scores) if anomaly_scores else None,
            "max": max(anomaly_scores) if anomaly_scores else None,
            "mean": sum(anomaly_scores) / len(anomaly_scores) if anomaly_scores else None,
        },
    }


CATEGORIES = frozenset(
    {
        "unclassified",
        "boolean",
        "union",
        "error_based",
        "time_based",
        "stacked",
        "comments",
        "encoded",
        "mixed_case",
        "whitespace",
        "nested",
        "keyword_obfuscation",
        "dialect",
        "search",
        "documentation",
        "tutorial",
        "error_description",
        "programming",
        "quoted",
        "product_keyword",
        "log_analysis",
        "natural_language",
    }
)
