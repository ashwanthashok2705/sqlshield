import json
from uuid import uuid4

import httpx
import pytest

from gateway_tests.conftest import body_for
from sqlshield_gateway import Action, DecisionEnum, Verdict
from sqlshield_gateway.policy import permits, validate_verdict


def specimen(decision="ALLOW"):
    correlation = str(uuid4())
    request = httpx.Request("POST", "http://test.invalid/detect", json={"query": "Notebook", "request_id": correlation})
    return body_for(request, decision), correlation


@pytest.mark.parametrize(
    "decision,action",
    [("ALLOW", Action.PERMIT), ("MONITOR", Action.PERMIT), ("REVIEW", Action.HOLD), ("BLOCK", Action.DENY)],
)
def test_authoritative_decisions(decision, action):
    body, correlation = specimen(decision)
    verdict = validate_verdict(json.dumps(body).encode(), correlation, "Notebook")
    assert verdict.action is action
    assert permits(verdict) is (action is Action.PERMIT)


@pytest.mark.parametrize(
    "path,value",
    [
        ("decision", "FUTURE_ALLOW"),
        ("decision", None),
        ("final_decision", "BLOCK"),
        ("is_blocked", True),
        ("status", "error"),
        ("degraded_mode", "false"),
        ("input_length", "8"),
        ("input_length", 9),
        ("request_id", "replayed"),
        ("risk_score", 99.0),
        ("hybrid_risk_score", -1.0),
        ("hybrid_risk_score", 101.0),
        ("hybrid_risk_score", float("nan")),
        ("hybrid_risk_score", float("inf")),
        ("ml_result.status", "UP"),
        ("ml_result.predicted_class", 2),
        ("ml_result.predicted_class", True),
        ("ml_result.malicious_probability", 1.1),
        ("ml_result.confidence", -0.1),
        ("ml_result.operating_threshold", 2.0),
        ("ml_result.inference_time_ms", -1.0),
        ("ml_result.inference_time_ms", float("inf")),
        ("ml_result.prediction", 1),
        ("ml_result.probability", 0.7),
        ("ml_result.error_message", "SYNTHETIC_PRIVATE"),
        ("ml_result.unknown", True),
        ("rule_result.match_count", 1),
        ("rule_result.is_malicious", True),
        ("rule_result.matched", True),
        ("rule_result.rules_evaluated", -1),
        ("rule_result.highest_severity", "UNKNOWN"),
        ("rule_result.evaluation_time_ms", -1.0),
        ("total_latency_ms", -1.0),
        ("query_length", 7),
        ("pretend_authorized", True),
        ("timestamp", "2000-01-01T00:00:00Z"),
        ("timestamp", "2000-01-01T00:00:00"),
    ],
)
def test_inconsistent_or_untrusted_values_cannot_permit(path, value):
    body, correlation = specimen()
    target = body
    parts = path.split(".")
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = value
    assert validate_verdict(json.dumps(body).encode(), correlation, "Notebook").action is not Action.PERMIT


@pytest.mark.parametrize(
    "missing", ["decision", "is_blocked", "ml_result", "rule_result", "degraded_mode", "timestamp", "input_length"]
)
def test_missing_required_contract_fields(missing):
    body, correlation = specimen()
    del body[missing]
    assert validate_verdict(json.dumps(body).encode(), correlation, "Notebook").action is Action.DENY


def test_optional_backend_fields_stay_optional():
    body, correlation = specimen()
    for name in ("anomaly_result", "warnings", "final_decision", "risk_score", "query_length"):
        del body[name]
    for name in ("prediction", "probability", "error_message", "operating_threshold"):
        del body["ml_result"][name]
    assert validate_verdict(json.dumps(body).encode(), correlation, "Notebook").action is Action.PERMIT


@pytest.mark.parametrize("component", ["ml_result", "rule_result"])
@pytest.mark.parametrize("status", ["degraded", "unavailable", "error"])
def test_explicit_component_degradation_denies(component, status):
    body, correlation = specimen()
    body[component]["status"] = status
    assert validate_verdict(json.dumps(body).encode(), correlation, "Notebook").action is Action.UNAVAILABLE


@pytest.mark.parametrize(
    "field,value",
    [
        ("status", "degraded"),
        ("weight", 0.1),
        ("observation_mode", False),
        ("normalized_score", -0.1),
        ("anomaly_score", 1.1),
        ("inference_time_ms", -1.0),
        ("raw_score", float("inf")),
        ("threshold", float("nan")),
    ],
)
def test_anomaly_observation_contract(field, value):
    body, correlation = specimen()
    body["anomaly_result"] = {
        "model_id": "test",
        "model_version": "test",
        "status": "available",
        "weight": 0.0,
        "observation_mode": True,
        "raw_score": 0.0,
        "anomaly_score": 0.5,
        "normalized_score": 0.5,
        "threshold": 0.5,
        "inference_time_ms": 0.0,
        "is_anomaly": False,
    }
    body["anomaly_result"][field] = value
    assert validate_verdict(json.dumps(body).encode(), correlation, "Notebook").action is not Action.PERMIT


@pytest.mark.parametrize(
    "body", [b"{", b"[]", b"{}", b"null", b"\xff", b'{"decision":"ALLOW","decision":"BLOCK"}', b'{"x":1e999}']
)
def test_bad_json_denies(body):
    assert validate_verdict(body, str(uuid4()), "Notebook").action is Action.DENY


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32", "utf-8-sig"])
def test_non_utf8_contract_is_rejected(encoding):
    body, correlation = specimen()
    assert validate_verdict(json.dumps(body).encode(encoding), correlation, "Notebook").action is Action.DENY


@pytest.mark.parametrize("decision", [None, DecisionEnum.BLOCK, DecisionEnum.REVIEW, "ALLOW"])
def test_untrusted_permit_boolean_is_not_authorization(decision):
    assert not permits(Verdict(Action.PERMIT, decision, "synthetic"))
