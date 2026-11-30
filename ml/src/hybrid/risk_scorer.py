"""Hybrid Risk Scorer for the SQLShield Detection Subsystem.

Combines calibrated machine learning malicious probabilities with deterministic rule
severities and category diversity into a normalized composite risk score [0.0, 100.0].
"""

from typing import Optional

from ml.src.hybrid.risk_config import HybridRiskConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    MLDetectionResult,
    MergedEvidence,
    RiskLevel,
    RuleDetectionResult,
)


class HybridRiskScorer:
    """Computes a normalized hybrid risk score from ML predictions and rule detections.
    
    Prevents double-counting, accounts for component degradation, and maps numeric
    scores into categorical risk levels.
    """

    def __init__(self, config: Optional[HybridRiskConfig] = None) -> None:
        self.config = config or HybridRiskConfig()

    def calculate_score(
        self,
        ml_result: MLDetectionResult,
        rule_result: RuleDetectionResult,
        evidence: Optional[MergedEvidence] = None,
    ) -> float:
        """Calculate the normalized hybrid risk score in range [0.0, 100.0].
        
        Args:
            ml_result: Prediction outputs from the ML adapter.
            rule_result: Match outputs from the Rule adapter.
            evidence: Consolidated evidence from the evidence merger.
            
        Returns:
            Float risk score between 0.0 (minimal risk) and 100.0 (extreme threat).
        """
        ml_ok = ml_result.status == ComponentStatus.AVAILABLE
        rule_ok = rule_result.status == ComponentStatus.AVAILABLE

        # Case 1: Both components are unavailable
        if not ml_ok and not rule_ok:
            return 0.0

        # Case 2: Only Rule engine is available (ML degraded)
        if not ml_ok and rule_ok:
            return min(100.0, max(0.0, rule_result.rule_score * self.config.degraded_rule_weight))

        # Case 3: Only ML model is available (Rules degraded)
        if ml_ok and not rule_ok:
            ml_score = ml_result.malicious_probability * 100.0
            return min(100.0, max(0.0, ml_score * self.config.degraded_ml_weight))

        # Case 4: Normal operation - both components available
        ml_score = ml_result.malicious_probability * 100.0
        rule_score = rule_result.rule_score

        # Priority-Aware Soft-Max: base score is driven by the strongest signal,
        # preventing artificial dampening when one detector is specialized/silent.
        base_score = max(ml_score, rule_score)

        # Supportive synergy: secondary signal reinforces confidence without double counting
        synergy = min(15.0, 0.15 * min(ml_score, rule_score))

        # Category diversity bonus for multi-vector attacks
        cat_bonus = 0.0
        if rule_result.independent_categories and len(rule_result.independent_categories) > 1:
            extra_cats = len(rule_result.independent_categories) - 1
            cat_bonus = min(
                extra_cats * self.config.category_bonus_per_extra,
                self.config.max_category_bonus,
            )

        raw_score = base_score + synergy + (self.config.weight_category * cat_bonus)
        return min(100.0, max(0.0, raw_score))

    @staticmethod
    def map_risk_level(score: float) -> RiskLevel:
        """Map a numeric risk score [0.0, 100.0] into a categorical RiskLevel."""
        if score < 20.0:
            return RiskLevel.LOW
        elif score < 50.0:
            return RiskLevel.MEDIUM
        elif score < 75.0:
            return RiskLevel.HIGH
        else:
            return RiskLevel.CRITICAL
