import json
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest

from ml.evaluation.adapters import AnomalyAdapter, Identity, Prediction, RulesAdapter, SVMAdapter, source_rules
from ml.evaluation.corpus import fixtures, load_corpus, robustness
from ml.evaluation.data import Dataset, EvaluationError, Sample, audit
from ml.evaluation.provenance import manifest, validate_manifest
from ml.evaluation.reporting import build_report, write_report
from ml.evaluation.runner import evaluate

ROOT = Path(__file__).resolve().parents[1]


def corpus():
    return load_corpus(ROOT / "ml/evaluation/corpus/security_cases.jsonl")[0]


def test_controlled_corpus_and_adapters_remain_fixture_only():
    data, variants = load_corpus(ROOT / "ml/evaluation/corpus/security_cases.jsonl")
    assert len(data.samples) == 55 and len(variants) == 15
    assert {s.label for s in data.samples} == {0, 1}
    for adapter in fixtures():
        result = evaluate(data, adapter)
        assert result["evidence"] == "FIXTURE"
        assert result["attempted"] == result["classified"] == 55
        assert robustness(data, variants, adapter)["paired_variants"] == 15
    assert fixtures()[1].identity.name == "anomaly_fixture"
    assert evaluate(data, fixtures()[1])["calibration"]["status"] == "NOT_MEASURED"
    assert evaluate(data, fixtures()[2])["enforcement_counts_not_classification"]["malicious_permitted"] == 35


def test_raw_input_passed_once_without_fitting_or_normalizing():
    component = Mock()
    component.predict.return_value = NS(
        status="AVAILABLE", predicted_class=1, malicious_probability=0.7, error_message=None
    )
    adapter = SVMAdapter(component, Identity("svm_fixture", "FIXTURE"))
    text = "%2527  UN/**/ION"
    assert adapter.predict(text).probability == 0.7
    component.predict.assert_called_once_with(text)
    component.fit.assert_not_called()


@pytest.mark.parametrize("status", ["unavailable", "degraded", "error", None, "UNKNOWN"])
def test_unavailable_components_are_not_benign_predictions(status):
    component = NS(
        predict=lambda text: NS(status=status, predicted_class=0, malicious_probability=0, error_message=None)
    )
    result = SVMAdapter(component, Identity("fixture", "FIXTURE")).predict("input")
    assert not result.healthy and result.label is None


def test_component_failures_not_silently_removed_from_denominator():
    component = Mock()
    component.predict.side_effect = RuntimeError("SYNTHETIC_PRIVATE")
    result = evaluate(corpus(), SVMAdapter(component, Identity("fixture", "FIXTURE")))
    assert result["attempted"] == result["unclassified_or_failed"] == 55
    assert result["classified"] == 0
    assert result["metrics_valid_predictions_only"]["accuracy"] is None
    assert "SYNTHETIC_PRIVATE" not in json.dumps(result)


@pytest.mark.parametrize(
    "identity", [Identity("svm_real", "TRUSTED_REAL"), Identity("svm_real", "TRUSTED_REAL", "ESTABLISHED")]
)
def test_real_evaluation_stays_blocked_even_for_empty_data(identity):
    component = Mock()
    adapter = SVMAdapter(component, identity)
    for data in (corpus(), Dataset("empty", "0" * 64, [])):
        with pytest.raises(EvaluationError):
            evaluate(data, adapter)
    component.predict.assert_not_called()


@pytest.mark.parametrize(
    "values",
    [
        {"label": True},
        {"label": 2},
        {"probability": float("nan")},
        {"probability": 2},
        {"risk_score": 101},
        {"decision": "FUTURE_ALLOW"},
        {"rule_ids": ("SYNTHETIC_PRIVATE",)},
        {"anomaly_score": -1},
        {"anomaly_threshold": float("inf")},
    ],
)
def test_malformed_component_results_rejected(values):
    with pytest.raises(EvaluationError):
        Prediction(**values)


def test_anomaly_score_is_not_probability_or_enforcement_weight():
    adapter = AnomalyAdapter(
        NS(predict=lambda text: NS(status="AVAILABLE", is_anomaly=True, anomaly_score=0.7, threshold=0.5)),
        Identity("fixture", "FIXTURE"),
    )
    prediction = adapter.predict("input")
    assert prediction.label == 1 and prediction.probability is None
    assert prediction.decision is None and prediction.risk_score is None


def test_actual_source_rules_and_report_redaction():
    adapter = source_rules()
    assert adapter.predict("' OR 1=1 --").label == 1
    result = evaluate(corpus(), adapter)
    assert result["evidence"] == "SOURCE_RULES" and result["rule_statistics"]
    assert result["calibration"]["status"] == "NOT_MEASURED"
    secret = "SYNTHETIC_PRIVATE_PAYLOAD_PASSWORD"
    data = Dataset("fixture", "0" * 64, [Sample(secret, secret, 0)])
    fake = RulesAdapter(
        NS(analyze=lambda text: NS(has_matches=True, match_count=1, matches=[NS(rule_id="RULE-SQLI-001")])),
        Identity("rules_fixture", "FIXTURE"),
    )
    result = evaluate(data, fake)
    assert result["error_analysis"][0]["sample_id"].startswith("sample_")
    assert secret not in json.dumps(result)


def test_reports_never_publish_fixture_metrics_as_real(tmp_path):
    data = corpus()
    report = build_report(
        evaluated_at="2026-11-17T00:00:00+00:00",
        dataset_audit=audit(data),
        components=[evaluate(data, fixtures()[0])],
        robustness={},
        split_summary={},
    )
    assert all(v["status"] == "NOT_MEASURED" for v in report["real_model_metrics"].values())
    output = tmp_path / "result"
    write_report(output, report, allowed_root=tmp_path)
    assert json.loads((output / "evaluation.json").read_text()) == report
    assert "NOT MEASURED" in (output / "evaluation.md").read_text()
    with pytest.raises(EvaluationError):
        write_report(output, report, allowed_root=tmp_path)
    with pytest.raises(EvaluationError):
        write_report(tmp_path.parent / "unrelated", report, allowed_root=tmp_path)
    report["components"][0]["evidence"] = "TRUSTED_REAL"
    with pytest.raises(EvaluationError):
        build_report(
            evaluated_at="now",
            dataset_audit=audit(data),
            components=report["components"],
            robustness={},
            split_summary={},
        )


def test_manifest_is_identity_only_never_self_attestation(monkeypatch):
    import ml.evaluation.provenance as provenance

    monkeypatch.setattr(provenance, "sha256_file", lambda path: "0" * 64)
    data = manifest(ROOT)
    validate_manifest(data)
    assert data["training_library_versions"] is None and data["training_code_version"] is None
    assert data["verified_export_timestamp"] is None
    assert not data["loading_approved"]
    data["provenance_status"] = "ESTABLISHED"
    with pytest.raises(EvaluationError):
        validate_manifest(data)


def test_conflicting_or_non_text_data_cannot_be_evaluated():
    for data in (
        Dataset("fixture", "0" * 64, [Sample("a", "same", 0), Sample("b", "same", 1)]),
        Dataset("fixture", "0" * 64, [], kind="feature_vectors"),
        Dataset("fixture", "0" * 64, [Sample("a", "text", None)]),
    ):
        with pytest.raises(EvaluationError):
            evaluate(data, fixtures()[0])


def test_parser_exclusions_cannot_be_hidden_by_valid_subset_metrics():
    from collections import Counter

    data = Dataset("fixture", "0" * 64, [Sample("a", "valid", 0)], issues=Counter(malformed_row=1), rows_seen=2)
    with pytest.raises(EvaluationError):
        evaluate(data, fixtures()[0])


def test_prediction_failure_categories_cannot_contain_private_text():
    with pytest.raises(EvaluationError) as caught:
        Prediction(healthy=False, failure="SYNTHETIC_PRIVATE")
    assert "SYNTHETIC_PRIVATE" not in str(caught.value)


def test_any_and_unspecified_dbms_are_distinct_production_profiles():
    text = "SELECT UTL_HTTP.REQUEST('http://example.invalid') FROM dual"
    any_profile = source_rules(dbms_context="ANY")
    all_profile = source_rules(dbms_context=None)
    assert "RULE-SQLI-010" in all_profile.predict(text).rule_ids
    assert "RULE-SQLI-010" not in any_profile.predict(text).rule_ids
    assert any_profile.identity.name == "source_rules_any"
    assert all_profile.identity.name == "source_rules_all"


def test_controlled_rule_baseline_reports_known_errors_without_hiding_them():
    # This records source-rule evidence, not a claim that these misses are safe.
    # A future approved rule improvement must supply a new comparable baseline.
    any_metrics = evaluate(corpus(), source_rules(dbms_context="ANY"))["metrics_valid_predictions_only"]
    all_metrics = evaluate(corpus(), source_rules(dbms_context=None))["metrics_valid_predictions_only"]
    assert tuple(any_metrics[k] for k in ("tp", "tn", "fp", "fn")) == (27, 18, 2, 8)
    assert tuple(all_metrics[k] for k in ("tp", "tn", "fp", "fn")) == (29, 18, 2, 6)


def test_rule_exceptions_are_not_scored_as_benign(monkeypatch):
    from ml.src.rules.rule_registry import default_registry

    rule = default_registry.get_all()[0]

    def failed(**kwargs):
        raise RuntimeError("SYNTHETIC_PRIVATE")

    monkeypatch.setattr(rule, "evaluate", failed)
    result = source_rules(dbms_context=None).predict("Notebook")
    assert result.label is None and not result.healthy
    # Production now propagates a sanitized failure instead of swallowing it.
    assert result.failure == "invalid_or_failed_component_output"


@pytest.mark.parametrize("change", ["extra", "dimension", "type", "hash", "approved"])
def test_manifest_schema_rejects_unsafe_or_fabricated_fields(change, monkeypatch):
    import ml.evaluation.provenance as provenance

    monkeypatch.setattr(provenance, "sha256_file", lambda path: "0" * 64)
    data = manifest(ROOT)
    if change == "extra":
        data["SYNTHETIC_PRIVATE"] = "hidden"
    elif change == "dimension":
        data["artifacts"][0]["expected_feature_dimension_from_metadata"] = 1
    elif change == "type":
        data["artifacts"][0]["model_type_expected_from_source"] = "SYNTHETIC_PRIVATE"
    elif change == "hash":
        data["artifacts"][0]["sha256"] = "not-a-hash"
    else:
        data["loading_approved"] = True
    with pytest.raises(EvaluationError) as caught:
        validate_manifest(data)
    assert "SYNTHETIC_PRIVATE" not in str(caught.value)
