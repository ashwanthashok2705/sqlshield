"""SQLShield Rule-Based Detection Engine.

Provides deterministic, pattern-based SQL injection detection with structured
evidence extraction, DBMS targeting, and multi-category rule evaluation.
"""

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.normalization import NormalizedView, RuleNormalizer
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity
from ml.src.rules.rule_config import RuleEngineConfig
from ml.src.rules.rule_engine import RuleEngine
from ml.src.rules.rule_registry import RuleRegistry, default_registry
from ml.src.rules.rule_result import EngineResult

# Ensure all standard rules are registered into default_registry on import
import ml.src.rules.rule_categories  # noqa: F401

__all__ = [
    "BaseRule",
    "RuleCategory",
    "Severity",
    "RuleMatch",
    "EngineResult",
    "RuleEngineConfig",
    "RuleNormalizer",
    "NormalizedView",
    "EvidenceExtractor",
    "RuleRegistry",
    "default_registry",
    "RuleEngine",
]
