"""Risk scoring configuration for the SQLShield Hybrid Detection Engine.

Defines the mathematical weights, severity scaling, category bonuses,
and fallback weighting policies for score fusion.
"""

from dataclasses import dataclass, field
from typing import Dict


@dataclass(frozen=True)
class HybridRiskConfig:
    """Configuration weights and modifiers for hybrid risk scoring.
    
    Attributes:
        weight_ml: Relative weight assigned to the ML malicious probability (0-100 scale).
        weight_rule: Relative weight assigned to the primary rule match signal.
        weight_category: Weight assigned to independent attack category diversity.
        severity_base_scores: Base points for matched rule severities before confidence scaling.
        category_bonus_per_extra: Additional risk points per extra distinct attack category.
        max_category_bonus: Cap on cumulative category diversity bonus.
        degraded_ml_weight: Scaling factor for ML score when rule engine is unavailable.
        degraded_rule_weight: Scaling factor for Rule score when ML model is unavailable.
    """
    weight_ml: float = 0.45
    weight_rule: float = 0.40
    weight_category: float = 0.15
    severity_base_scores: Dict[str, float] = field(
        default_factory=lambda: {
            "CRITICAL": 100.0,
            "HIGH": 80.0,
            "MEDIUM": 50.0,
            "LOW": 25.0,
            "INFO": 10.0,
        }
    )
    category_bonus_per_extra: float = 15.0
    max_category_bonus: float = 30.0
    degraded_ml_weight: float = 1.0
    degraded_rule_weight: float = 1.0

    def __post_init__(self) -> None:
        # Validate that weights sum to approximately 1.0 in normal operating mode
        weight_sum = self.weight_ml + self.weight_rule + self.weight_category
        if not (0.99 <= weight_sum <= 1.01):
            raise ValueError(
                f"Scoring weights must sum to 1.0, got {weight_sum:.4f} "
                f"(ml={self.weight_ml}, rule={self.weight_rule}, cat={self.weight_category})"
            )
