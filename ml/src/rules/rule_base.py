"""Base classes and data contracts for the SQLShield Rule-Based Detection Engine.

Defines the core abstractions, severity levels, rule categories, and result
structures used across all deterministic SQL injection detection rules.
"""

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    """Severity ratings for rule matches.
    
    Ordered by critical impact: CRITICAL > HIGH > MEDIUM > LOW > INFO.
    """
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Integer priority rank for ordering (higher is more severe)."""
        ranks = {
            "INFO": 1,
            "LOW": 2,
            "MEDIUM": 3,
            "HIGH": 4,
            "CRITICAL": 5,
        }
        return ranks[self.value]

    def __lt__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


class RuleCategory(str, Enum):
    """Functional categories for SQL injection detection rules."""
    TAUTOLOGY = "tautology"
    UNION = "union"
    COMMENT = "comment"
    STACKED_QUERY = "stacked_query"
    TIME_BASED = "time_based"
    ERROR_BASED = "error_based"
    ENCODING = "encoding"
    DBMS_SPECIFIC = "dbms_specific"
    SUSPICIOUS_STRUCTURE = "suspicious_structure"


@dataclass(frozen=True)
class RuleMatch:
    """Represents a single rule match with detailed detection evidence.
    
    Attributes:
        rule_id: Unique stable rule identifier (e.g., 'RULE-SQLI-001').
        rule_name: Human-readable name of the matched rule.
        category: Rule category enumeration.
        severity: Severity level of the match.
        confidence: Engineering confidence score (0.0 to 1.0).
        matched_pattern: Description of the specific pattern or mechanism matched.
        evidence_summary: Human-readable summary of the detection evidence.
        start_offset: 0-indexed start character offset in raw text, if available.
        end_offset: 0-indexed end character offset in raw text, if available.
        matched_text: Snippet of matched input (safely truncated/redacted).
        dbms_scope: List of DBMS families applicable (e.g. ['MYSQL'], ['ANY']).
        recommendation: Defensive guidance or recommended action hint.
    """
    rule_id: str
    rule_name: str
    category: RuleCategory
    severity: Severity
    confidence: float
    matched_pattern: str
    evidence_summary: str
    start_offset: Optional[int] = None
    end_offset: Optional[int] = None
    matched_text: str = ""
    dbms_scope: List[str] = field(default_factory=lambda: ["ANY"])
    recommendation: str = "Review parameter value and use parameterized queries."

    def to_dict(self) -> Dict[str, Any]:
        """Convert the rule match to a JSON-serializable dictionary."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 4),
            "matched_pattern": self.matched_pattern,
            "evidence_summary": self.evidence_summary,
            "start_offset": self.start_offset,
            "end_offset": self.end_offset,
            "matched_text": self.matched_text,
            "dbms_scope": list(self.dbms_scope),
            "recommendation": self.recommendation,
        }


class BaseRule(ABC):
    """Abstract base class for all deterministic SQL injection detection rules.
    
    Subclasses implement the evaluate method and provide static rule metadata.
    """

    rule_id: str
    rule_name: str
    category: RuleCategory
    severity: Severity
    confidence: float
    description: str
    enabled: bool = True
    dbms_scope: List[str] = ["ANY"]

    def __init__(
        self,
        enabled: bool = True,
        confidence_override: Optional[float] = None,
        severity_override: Optional[Severity] = None,
    ) -> None:
        self.enabled = enabled
        if confidence_override is not None:
            if not 0.0 <= confidence_override <= 1.0:
                raise ValueError(
                    f"Confidence must be between 0.0 and 1.0, got {confidence_override}"
                )
            self.confidence = confidence_override
        if severity_override is not None:
            self.severity = severity_override

    @abstractmethod
    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        """Evaluate the rule against raw and normalized text.
        
        Args:
            raw_text: Original raw input string before normalization.
            normalized_text: Preprocessed/normalized input string.
            context: Optional contextual parameters (e.g. dbms, parameter_type).
            
        Returns:
            List of RuleMatch instances (empty if rule does not trigger).
        """
        pass

    def create_match(
        self,
        matched_pattern: str,
        evidence_summary: str,
        start_offset: Optional[int] = None,
        end_offset: Optional[int] = None,
        matched_text: str = "",
        recommendation: Optional[str] = None,
    ) -> RuleMatch:
        """Helper to create a RuleMatch instance with the rule's metadata."""
        return RuleMatch(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            category=self.category,
            severity=self.severity,
            confidence=self.confidence,
            matched_pattern=matched_pattern,
            evidence_summary=evidence_summary,
            start_offset=start_offset,
            end_offset=end_offset,
            matched_text=matched_text,
            dbms_scope=list(self.dbms_scope),
            recommendation=recommendation
            or "Review parameter value and use parameterized queries.",
        )

    def is_applicable_for_dbms(self, target_dbms: Optional[str]) -> bool:
        """Check if this rule applies to the specified target DBMS."""
        if not target_dbms or "ANY" in self.dbms_scope:
            return True
        return target_dbms.upper() in [d.upper() for d in self.dbms_scope]

    def get_metadata(self) -> Dict[str, Any]:
        """Retrieve rule metadata as a dictionary."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "description": self.description,
            "enabled": self.enabled,
            "dbms_scope": list(self.dbms_scope),
        }
