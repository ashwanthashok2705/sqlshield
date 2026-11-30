"""Authoritative strict validation and fail-closed policy."""

import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, NoReturn

from pydantic import BaseModel, ValidationError

from sqlshield_gateway.events import FailureCategory
from sqlshield_gateway.schemas import DecisionEnum, DetectionResponse


class Action(StrEnum):
    PERMIT = "PERMIT"
    DENY = "DENY"
    HOLD = "HOLD"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class Verdict:
    action: Action
    decision: DecisionEnum | None
    reason: str
    correlation_id: str = ""
    failure: FailureCategory = FailureCategory.NONE


def permits(verdict: Verdict) -> bool:
    """The only predicate authorizing issuance of an execution context."""
    return (
        type(verdict) is Verdict
        and verdict.action is Action.PERMIT
        and type(verdict.decision) is DecisionEnum
        and verdict.decision in {DecisionEnum.ALLOW, DecisionEnum.MONITOR}
        and verdict.reason == "validated_decision"
        and verdict.failure is FailureCategory.NONE
    )


class InvalidDetectorResponse(ValueError):
    """No detector body or exception text is exposed through this type."""


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidDetectorResponse()
        result[key] = value
    return result


def finite_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise InvalidDetectorResponse()
    return number


def reject_constant(value: str) -> NoReturn:
    raise InvalidDetectorResponse()


def known_fields(raw: Any, model: Any) -> None:
    if isinstance(model, BaseModel):
        if not isinstance(raw, dict) or not set(raw) <= set(type(model).model_fields):
            raise InvalidDetectorResponse()
        for key, value in raw.items():
            known_fields(value, getattr(model, key))
    elif isinstance(model, list):
        for value, parsed in zip(raw, model, strict=True):
            known_fields(value, parsed)


def validate_verdict(body: bytes, correlation: str, search: str) -> Verdict:
    try:
        text = body.decode("utf-8", errors="strict")
        raw = json.loads(
            text, object_pairs_hook=unique_object, parse_float=finite_number, parse_constant=reject_constant
        )
        response = DetectionResponse.model_validate_json(text, strict=True)
        known_fields(raw, response)
        if (
            response.status != "success"
            or response.request_id != correlation
            or response.input_length != len(search)
            or response.is_blocked != (response.decision == DecisionEnum.BLOCK)
            or (response.final_decision is not None and response.final_decision != response.decision)
            or (response.risk_score is not None and response.risk_score != response.hybrid_risk_score)
            or (response.query_length is not None and response.query_length != len(search))
            or not math.isfinite(response.hybrid_risk_score)
            or not 0 <= response.hybrid_risk_score <= 100
            or response.timestamp.tzinfo is None
            or abs((datetime.now(UTC) - response.timestamp).total_seconds()) > 60
        ):
            raise InvalidDetectorResponse()
        components = [response.ml_result, response.rule_result]
        if response.anomaly_result is not None:
            components.append(response.anomaly_result)
            if not response.anomaly_result.observation_mode or response.anomaly_result.weight != 0:
                raise InvalidDetectorResponse()
        if any(c.status not in {"available", "degraded", "unavailable", "error"} for c in components):
            raise InvalidDetectorResponse()
        if response.degraded_mode or any(c.status != "available" for c in components) or response.warnings:
            return Verdict(Action.UNAVAILABLE, None, "detector_degraded", failure=FailureCategory.DEGRADED)
        if any(c.error_message for c in components):
            raise InvalidDetectorResponse()
        ml = response.ml_result
        if (
            ml.predicted_class not in {0, 1}
            or any(
                not math.isfinite(v) or not 0 <= v <= 1
                for v in (ml.malicious_probability, ml.confidence, ml.operating_threshold)
            )
            or (ml.prediction is not None and ml.prediction != ml.predicted_class)
            or (ml.probability is not None and ml.probability != ml.malicious_probability)
            or response.rule_result.match_count < 0
            or response.rule_result.match_count != len(response.rule_result.matches)
            or response.rule_result.is_malicious != (response.rule_result.match_count > 0)
            or (
                response.rule_result.matched is not None
                and response.rule_result.matched != response.rule_result.is_malicious
            )
            or any(
                not math.isfinite(v) or v < 0
                for v in (response.total_latency_ms, ml.inference_time_ms, response.rule_result.evaluation_time_ms)
            )
        ):
            raise InvalidDetectorResponse()
        rule = response.rule_result
        if rule.rules_evaluated < 0 or rule.highest_severity not in {
            "NONE",
            "INFO",
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL",
        }:
            raise InvalidDetectorResponse()
        for match in rule.matches:
            if (
                not math.isfinite(match.confidence)
                or not 0 <= match.confidence <= 1
                or match.severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
                or any(v is not None and v < 0 for v in (match.start_offset, match.end_offset))
                or (
                    match.start_offset is not None
                    and match.end_offset is not None
                    and match.start_offset > match.end_offset
                )
            ):
                raise InvalidDetectorResponse()
        anomaly = response.anomaly_result
        if anomaly is not None and (
            any(not math.isfinite(v) for v in (anomaly.raw_score, anomaly.threshold, anomaly.inference_time_ms))
            or anomaly.inference_time_ms < 0
            or any(not math.isfinite(v) or not 0 <= v <= 1 for v in (anomaly.anomaly_score, anomaly.normalized_score))
        ):
            raise InvalidDetectorResponse()
        action = {
            DecisionEnum.ALLOW: Action.PERMIT,
            DecisionEnum.MONITOR: Action.PERMIT,
            DecisionEnum.REVIEW: Action.HOLD,
            DecisionEnum.BLOCK: Action.DENY,
        }[response.decision]
        return Verdict(action, response.decision, "validated_decision")
    except (ValueError, TypeError, KeyError, AttributeError, ValidationError, RecursionError, OverflowError):
        return Verdict(Action.DENY, None, "invalid_detector_response", failure=FailureCategory.INVALID_RESPONSE)
