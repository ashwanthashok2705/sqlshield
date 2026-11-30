"""SQLShield Hybrid Detection Engine package.

Unifies Machine Learning probabilistic classification with Deterministic Rule-Based
detection to provide explainable risk scoring and actionable security decisions.
"""

from ml.src.hybrid.decision_engine import DecisionEngine
from ml.src.hybrid.evidence_merger import EvidenceMerger
from ml.src.hybrid.hybrid_engine import HybridDetectionEngine
from ml.src.hybrid.ml_adapter import MLModelAdapter
from ml.src.hybrid.policy_config import PolicyConfig
from ml.src.hybrid.risk_config import HybridRiskConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    Decision,
    HybridDetectionResult,
    MLDetectionResult,
    MergedEvidence,
    RiskLevel,
    RuleDetectionResult,
)
from ml.src.hybrid.risk_scorer import HybridRiskScorer
from ml.src.hybrid.rule_adapter import RuleEngineAdapter
from ml.src.hybrid.version import __version__

__all__ = [
    "HybridDetectionEngine",
    "MLModelAdapter",
    "RuleEngineAdapter",
    "EvidenceMerger",
    "HybridRiskScorer",
    "DecisionEngine",
    "HybridRiskConfig",
    "PolicyConfig",
    "Decision",
    "RiskLevel",
    "ComponentStatus",
    "HybridDetectionResult",
    "MLDetectionResult",
    "RuleDetectionResult",
    "MergedEvidence",
    "__version__",
]
