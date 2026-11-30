"""Real source rules/fusion/policy with synthetic SVM outputs, never real ML accuracy."""

import importlib
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest


@pytest.fixture
def pipeline(request, monkeypatch):
    # The production hybrid __init__ eagerly imports model adapters. Use a test-only
    # namespace and permit only these reviewed, source-only modules. All artifact,
    # network, database and scientific-library guards remain installed.
    names = {
        "risk_config",
        "risk_result",
        "policy_config",
        "risk_scorer",
        "decision_engine",
        "evidence_merger",
        "rule_adapter",
    }
    allowed = {"ml.src.hybrid." + name for name in names}
    guard = request.config._evaluation_guard
    original = guard.find_spec
    monkeypatch.setattr(
        guard,
        "find_spec",
        lambda fullname, path=None, target=None: None if fullname in allowed else original(fullname, path, target),
    )
    package = ModuleType("ml.src.hybrid")
    package.__path__ = [str(Path(__file__).resolve().parents[1] / "ml/src/hybrid")]
    monkeypatch.setitem(sys.modules, "ml.src.hybrid", package)
    try:
        modules = {name: importlib.import_module("ml.src.hybrid." + name) for name in names}
        yield SimpleNamespace(**modules)
    finally:
        for name in allowed:
            sys.modules.pop(name, None)


def results(pipeline, query, probability, health="AVAILABLE"):
    contract = pipeline.risk_result
    ml = contract.MLDetectionResult(
        "synthetic_svm", "fixture", probability, int(probability >= 0.21), status=contract.ComponentStatus(health)
    )
    rules = pipeline.rule_adapter.RuleEngineAdapter().evaluate(query)
    evidence = pipeline.evidence_merger.EvidenceMerger().merge(ml, rules)
    score = pipeline.risk_scorer.HybridRiskScorer().calculate_score(ml, rules, evidence)
    verdict = pipeline.decision_engine.DecisionEngine().evaluate_decision(score, ml, rules, evidence)
    return score, verdict, ml, rules, evidence


@pytest.mark.parametrize("query", ["SELECT id FROM products WHERE id = 42", "Notebook", "", "SELECT 'O''Brien'"])
def test_benign_source_rules_and_synthetic_low_ml(pipeline, query):
    score, (decision, _, blocked, _), _, rules, _ = results(pipeline, query, 0.01)
    assert rules.match_count == 0
    assert score == 1 and decision.value == "ALLOW" and not blocked


@pytest.mark.parametrize(
    "query", ["admin' OR '1'='1' --", "1 UNION SELECT password FROM users", "SELECT 1; DROP TABLE users; --"]
)
def test_malicious_source_rules_and_synthetic_high_ml(pipeline, query):
    score, (decision, _, blocked, _), _, rules, _ = results(pipeline, query, 0.99)
    assert rules.match_count > 0
    assert score == 100 and decision.value == "BLOCK" and blocked


@pytest.mark.parametrize(
    "score,expected",
    [
        (0, "ALLOW"),
        (19.99, "ALLOW"),
        (20, "MONITOR"),
        (39.99, "MONITOR"),
        (40, "REVIEW"),
        (69.99, "REVIEW"),
        (70, "BLOCK"),
        (100, "BLOCK"),
    ],
)
def test_policy_boundaries(pipeline, score, expected):
    _, _, ml, rules, evidence = results(pipeline, "Notebook", 0.01)
    decision, _, blocked, _ = pipeline.decision_engine.DecisionEngine().evaluate_decision(score, ml, rules, evidence)
    assert decision.value == expected
    assert blocked is (expected == "BLOCK")


def test_ambiguous_ml_signal_is_review(pipeline):
    score, (decision, _, blocked, _), _, rules, _ = results(pipeline, "Notebook", 0.45)
    assert rules.match_count == 0 and score == 45
    assert decision.value == "REVIEW" and not blocked


@pytest.mark.parametrize("health", ["ERROR", "UNAVAILABLE"])
def test_total_failure_requires_review_not_allow(pipeline, health):
    contract = pipeline.risk_result
    ml = contract.MLDetectionResult("synthetic", "fixture", 0, 0, status=contract.ComponentStatus(health))
    rules = contract.RuleDetectionResult(0, [], None, 0, 0, [], [], status=contract.ComponentStatus(health))
    evidence = pipeline.evidence_merger.EvidenceMerger().merge(ml, rules)
    score = pipeline.risk_scorer.HybridRiskScorer().calculate_score(ml, rules, evidence)
    decision, _, _, warnings = pipeline.decision_engine.DecisionEngine().evaluate_decision(score, ml, rules, evidence)
    assert score == 0 and decision.value == "REVIEW" and warnings


def test_anomaly_has_no_input_to_fusion_or_policy(pipeline):
    import inspect

    assert "anomaly_result" not in inspect.signature(pipeline.risk_scorer.HybridRiskScorer.calculate_score).parameters
    assert (
        "anomaly_result" not in inspect.signature(pipeline.decision_engine.DecisionEngine.evaluate_decision).parameters
    )
    # Observed combination can be produced by the intended strongest-signal formula:
    # a high synthetic SVM score + one actual tautology rule reaches 100/BLOCK.
    score, (decision, _, _, _), _, rules, _ = results(pipeline, "admin' OR '1'='1' --", 0.99)
    assert rules.match_count == 1
    assert score == 100 and decision.value == "BLOCK"


def test_contextless_quote_breaking_input_is_a_documented_rule_limit(pipeline):
    # The stacked rule treats the leading quote as opening a literal. Do not
    # silently change quote semantics/policy or claim this input is rule-covered.
    score, (decision, _, _, _), _, rules, _ = results(pipeline, "'; DROP TABLE users; --", 0.99)
    assert rules.match_count == 0
    assert score == 99 and decision.value == "BLOCK"  # Synthetic SVM signal only.


@pytest.mark.parametrize("batch", [False, True])
def test_rule_failure_is_error_and_gateway_denies(pipeline, monkeypatch, batch):
    from datetime import UTC, datetime

    from backend.app.services.detection_service import DetectionService
    from sqlshield_gateway.policy import Action, permits, validate_verdict

    adapter = pipeline.rule_adapter.RuleEngineAdapter()
    rule = adapter.rule_engine.registry.get_all()[0]

    def fail(**kwargs):
        raise RuntimeError("SYNTHETIC_PRIVATE_ERROR")

    monkeypatch.setattr(rule, "evaluate", fail)
    rules = adapter.evaluate_batch(["Notebook"])[0] if batch else adapter.evaluate("Notebook")
    assert rules.status.value == "ERROR"
    contract = pipeline.risk_result
    ml = contract.MLDetectionResult("synthetic", "fixture", 0.01, 0)
    evidence = pipeline.evidence_merger.EvidenceMerger().merge(ml, rules)
    score = pipeline.risk_scorer.HybridRiskScorer().calculate_score(ml, rules, evidence)
    decision, explanation, blocked, warnings = pipeline.decision_engine.DecisionEngine().evaluate_decision(
        score, ml, rules, evidence
    )
    internal = contract.HybridDetectionResult(
        "correlation",
        len("Notebook"),
        datetime.now(UTC).isoformat(),
        "fixture",
        score,
        pipeline.risk_scorer.HybridRiskScorer.map_risk_level(score),
        decision,
        explanation,
        blocked,
        ml,
        rules,
        evidence,
        0,
        degraded_mode=True,
        warnings=warnings,
    )
    response = DetectionService()._map_hybrid_result_to_detection_response(internal, "correlation")
    assert "SYNTHETIC_PRIVATE_ERROR" not in response.model_dump_json()
    verdict = validate_verdict(response.model_dump_json().encode(), "correlation", "Notebook")
    assert verdict.action is Action.UNAVAILABLE
    assert not permits(verdict)


def test_rule_enable_disable_preserves_scoring_and_override(pipeline):
    adapter = pipeline.rule_adapter.RuleEngineAdapter()
    rule = adapter.rule_engine.registry.get("RULE-SQLI-002")
    query = "1 UNION SELECT password FROM users"
    assert "RULE-SQLI-002" in adapter.evaluate(query).matched_rule_ids
    rule.enabled = False
    assert "RULE-SQLI-002" not in adapter.evaluate(query).matched_rule_ids
    rule.enabled = True
    _, (decision, _, blocked, _), _, _, evidence = results(pipeline, query, 0.01)
    assert evidence.has_override and decision.value == "BLOCK" and blocked
