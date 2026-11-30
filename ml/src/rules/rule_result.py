"""Result structures for the SQLShield Rule-Based Detection Engine.

Encapsulates aggregate engine execution results, matched rules, highest severity,
timing metrics, and serialization helpers.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ml.src.rules.rule_base import RuleMatch, Severity


@dataclass(frozen=True)
class EngineResult:
    """Aggregate result from analyzing a single input text.
    
    Attributes:
        input_id: Optional tracking identifier for the evaluated input.
        has_matches: Boolean flag indicating if one or more rules triggered.
        match_count: Total number of rule matches detected.
        matches: List of individual RuleMatch instances.
        highest_severity: Highest severity among triggered rules, or None.
        execution_time_ms: Total engine analysis time in milliseconds.
        engine_version: Version string of the rule engine.
        input_length: Length of original input string evaluated.
    """
    input_id: Optional[str]
    has_matches: bool
    match_count: int
    matches: List[RuleMatch]
    highest_severity: Optional[Severity]
    execution_time_ms: float
    engine_version: str = "1.0.0"
    input_length: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """Convert engine result to a JSON-serializable dictionary."""
        return {
            "input_id": self.input_id,
            "has_matches": self.has_matches,
            "match_count": self.match_count,
            "highest_severity": self.highest_severity.value if self.highest_severity else None,
            "execution_time_ms": round(self.execution_time_ms, 4),
            "engine_version": self.engine_version,
            "input_length": self.input_length,
            "matches": [match.to_dict() for match in self.matches],
        }
