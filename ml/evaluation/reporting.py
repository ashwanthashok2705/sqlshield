"""Explicit safe report projection. Artifact-free CLI cannot publish real ML metrics."""

import json
from pathlib import Path

from ml.evaluation.data import EvaluationError


def build_report(
    *,
    evaluated_at: str,
    dataset_audit: dict,
    components: list[dict],
    robustness: dict,
    split_summary: dict,
    repository_audit: dict | None = None,
    artifact_manifest: dict | None = None,
) -> dict:
    if any(c["evidence"] not in {"FIXTURE", "SOURCE_RULES"} for c in components):
        raise EvaluationError("The artifact-free report cannot publish real-model measurements.")
    return {
        "schema_version": 1,
        "evaluated_at_utc": evaluated_at,
        "evaluation_mode": "ARTIFACT_FREE_CONTROLLED_CORPUS",
        "positive_label": 1,
        "dataset": dataset_audit,
        "configuration": {
            "seed": 42,
            "production_changes": False,
            "probability_threshold_reference": 0.21,
            "analysis_only_hybrid_classification_reference": 40.0,
            "decision_boundaries_from_source": {"monitor": 20, "review": 40, "block": 70},
            "anomaly_enforcement_weight": 0,
        },
        "components": components,
        "robustness": robustness,
        "proposed_group_split": split_summary,
        "repository_audit": repository_audit,
        "artifact_manifest": artifact_manifest,
        "real_model_metrics": {
            name: {"status": "NOT_MEASURED", "reason": "artifact trust/loading approval unresolved"}
            for name in ("linear_svm", "isolation_forest", "full_hybrid")
        },
        "threshold_recommendation": {
            "status": "NOT_RECOMMENDED",
            "reason": "no comparable trusted real-model baseline; production thresholds unchanged",
        },
        "limitations": [
            "Synthetic context labels are not an independent real-world test set.",
            "Rule-source measurements apply only to this controlled corpus and input abstraction.",
            "Wilson intervals assume independent Bernoulli trials; template-related cases violate that assumption.",
            "No SQL execution, network, model deserialization, training, recalibration or deployment occurred.",
        ],
    }


def markdown(report: dict) -> str:
    lines = [
        "# Artifact-free SQLShield evaluation",
        "",
        "Real-model metrics: **NOT MEASURED**.",
        "Source rules and fixture measurements below are on the controlled synthetic corpus only.",
        "",
        "| Component | Evidence | Classified / attempted | TP | TN | FP | FN | Accuracy on classified only |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for component in report["components"]:
        m = component["metrics_valid_predictions_only"]
        lines.append(
            f"| {component['component']} | {component['evidence']} | {component['classified']} / {component['attempted']} | {m['tp']} | {m['tn']} | {m['fp']} | {m['fn']} | {m['accuracy']} |"
        )
    lines += ["", "## Error categories (no raw inputs)", ""]
    for c in report["components"]:
        lines += [f"### {c['component']}", "", json.dumps(c["error_categories"], sort_keys=True), ""]
    lines += [
        "## Threshold and calibration interpretation",
        "",
        "Probability sweeps and reliability bins are descriptive fixture diagnostics, not production recommendations.",
        "Anomaly scores are not probabilities. Hybrid risk classification is an explicit analysis-only proxy.",
        "",
        "Controlled corpus class balance: " + json.dumps(report["dataset"]["class_balance"], sort_keys=True),
        "",
    ]
    for component in report["components"]:
        if "bins" not in component["calibration"]:
            continue
        lines += [
            "### " + component["component"] + " reliability bins (fixture only)",
            "",
            "| Lower | Upper | Count | Mean probability | Positive frequency |",
            "|---:|---:|---:|---:|---:|",
        ]
        for b in component["calibration"]["bins"]:
            lines.append(
                f"| {b['lower']} | {b['upper']} | {b['count']} | {b['mean_probability']} | {b['positive_frequency']} |"
            )
        lines.append("")
    lines += [
        "## Limitations",
        "",
        *["* " + v for v in report["limitations"]],
        "",
        "See evaluation.json for counts, class balance, confusion matrices, calibration bins, rule statistics,",
        "bounded pseudonymous error records, provenance, configuration and dataset overlap results.",
        "",
    ]
    return "\n".join(lines)


def write_report(output: Path, report: dict, *, allowed_root: Path) -> None:
    allowed = allowed_root.resolve()
    destination = output.absolute()
    if (
        destination.exists()
        or not destination.resolve().is_relative_to(allowed)
        or destination.resolve() == allowed
        or any(p.is_symlink() or p.is_junction() for p in (destination, *destination.parents))
    ):
        raise EvaluationError(
            "Use a fresh output directory inside the evaluation result root; links and overwrites are forbidden."
        )
    encoded = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
    text = markdown(report)
    destination.mkdir(parents=True, exist_ok=False)
    (destination / "evaluation.json").write_text(encoded, encoding="utf-8")
    (destination / "evaluation.md").write_text(text, encoding="utf-8")
