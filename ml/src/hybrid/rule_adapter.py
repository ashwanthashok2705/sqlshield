"""Rule Engine Adapter for the SQLShield Hybrid Detection Engine.

Encapsulates execution, scoring normalization, and error isolation for the Phase 5
Deterministic Rule-Based Detection Engine.
"""

import time
from typing import Any, Dict, List, Optional

from ml.src.hybrid.risk_config import HybridRiskConfig
from ml.src.hybrid.risk_result import ComponentStatus, RuleDetectionResult
from ml.src.rules import RuleEngine, RuleEngineConfig


class RuleEngineAdapter:
    """Adapter bridging the Phase 5 RuleEngine into the hybrid detection subsystem.
    
    Translates raw rule matches into normalized rule risk scores, computes distinct
    attack category diversity, and handles failure modes gracefully.
    """

    def __init__(
        self,
        rule_engine: Optional[RuleEngine] = None,
        risk_config: Optional[HybridRiskConfig] = None,
    ) -> None:
        self.rule_engine = rule_engine or RuleEngine()
        self.risk_config = risk_config or HybridRiskConfig()
        self._is_available: bool = True

    @property
    def is_available(self) -> bool:
        return self._is_available

    def evaluate(
        self,
        raw_query: Optional[str],
        dbms_context: Optional[str] = None,
    ) -> RuleDetectionResult:
        """Evaluate a single raw SQL query string against registered rules.
        
        Args:
            raw_query: Raw SQL input string.
            dbms_context: Optional target DBMS name.
            
        Returns:
            RuleDetectionResult containing matched rules, highest severity, and score.
        """
        start_time = time.perf_counter()

        if not self._is_available:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return RuleDetectionResult(
                match_count=0,
                matched_rule_ids=[],
                highest_severity=None,
                max_confidence=0.0,
                rule_score=0.0,
                independent_categories=[],
                matches=[],
                execution_time_ms=elapsed_ms,
                status=ComponentStatus.UNAVAILABLE,
                error_message="Rule engine component is unavailable.",
            )

        try:
            res = self.rule_engine.analyze(raw_query, dbms_context=dbms_context)
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0

            if not res.has_matches:
                return RuleDetectionResult(
                    match_count=0,
                    matched_rule_ids=[],
                    highest_severity=None,
                    max_confidence=0.0,
                    rule_score=0.0,
                    independent_categories=[],
                    matches=[],
                    execution_time_ms=elapsed_ms,
                    status=ComponentStatus.AVAILABLE,
                )

            matched_rule_ids = [m.rule_id for m in res.matches]
            highest_sev_str = res.highest_severity.value if res.highest_severity else None
            max_conf = max((m.confidence for m in res.matches), default=0.0)

            # Distinct categories represented
            categories = sorted(list({m.category.value for m in res.matches}))

            # Base rule score = (Base score of highest severity) * (highest confidence for that severity)
            base_score = 0.0
            if highest_sev_str and highest_sev_str in self.risk_config.severity_base_scores:
                sev_points = self.risk_config.severity_base_scores[highest_sev_str]
                # Find max confidence among matches with the highest severity
                sev_matches_conf = [
                    m.confidence for m in res.matches if m.severity.value == highest_sev_str
                ]
                conf_mod = max(sev_matches_conf, default=max_conf)
                base_score = sev_points * conf_mod

            # Category diversity bonus: extra distinct categories add incremental confidence
            category_bonus = 0.0
            if len(categories) > 1:
                extra_cats = len(categories) - 1
                category_bonus = min(
                    extra_cats * self.risk_config.category_bonus_per_extra,
                    self.risk_config.max_category_bonus,
                )

            normalized_rule_score = min(100.0, base_score + category_bonus)

            return RuleDetectionResult(
                match_count=res.match_count,
                matched_rule_ids=matched_rule_ids,
                highest_severity=highest_sev_str,
                max_confidence=max_conf,
                rule_score=normalized_rule_score,
                independent_categories=categories,
                matches=[m.to_dict() for m in res.matches],
                execution_time_ms=elapsed_ms,
                status=ComponentStatus.AVAILABLE,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return RuleDetectionResult(
                match_count=0,
                matched_rule_ids=[],
                highest_severity=None,
                max_confidence=0.0,
                rule_score=0.0,
                independent_categories=[],
                matches=[],
                execution_time_ms=elapsed_ms,
                status=ComponentStatus.ERROR,
                error_message=f"Rule evaluation error: {str(exc)}",
            )

    def evaluate_batch(
        self,
        queries: List[str],
        dbms_context: Optional[str] = None,
    ) -> List[RuleDetectionResult]:
        """Evaluate a batch of raw SQL queries sequentially."""
        return [self.evaluate(q, dbms_context=dbms_context) for q in queries]
