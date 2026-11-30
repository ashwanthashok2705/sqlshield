"""Configuration for the SQLShield Rule-Based Detection Engine.

Provides flexible, immutable configuration for rule selection, category filtering,
DBMS scope targeting, input bounds, and evidence formatting.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Set

from ml.src.rules.rule_base import RuleCategory, Severity


@dataclass(frozen=True)
class RuleEngineConfig:
    """Configuration settings for RuleEngine execution.
    
    Attributes:
        enabled_rule_ids: Specific set of rule IDs to run (if None, all enabled rules run).
        disabled_rule_ids: Specific set of rule IDs to exclude.
        category_filter: Set of categories to evaluate (if None, all categories evaluated).
        min_severity: Minimum severity threshold required for a rule match to be returned.
        target_dbms: Optional target DBMS to filter applicability (e.g. 'MYSQL', 'POSTGRESQL').
        max_input_length: Maximum allowed character length for analyzed input (guards against ReDoS).
        enable_normalization: Whether to compute normalized/decoded text views for rules.
        bounded_decode_depth: Maximum recursion depth for URL decoding (prevents infinite decoding).
        redact_sensitive_evidence: Whether to redact sensitive tokens in evidence snippets.
        max_evidence_snippet_length: Maximum character length for matched_text snippets.
    """
    enabled_rule_ids: Optional[Set[str]] = None
    disabled_rule_ids: Set[str] = field(default_factory=set)
    category_filter: Optional[Set[RuleCategory]] = None
    min_severity: Optional[Severity] = None
    target_dbms: Optional[str] = None
    max_input_length: int = 100_000
    enable_normalization: bool = True
    bounded_decode_depth: int = 3
    redact_sensitive_evidence: bool = True
    max_evidence_snippet_length: int = 120

    def is_rule_active(self, rule_id: str, category: RuleCategory, dbms_scope: list[str]) -> bool:
        """Check if a rule is active under this configuration."""
        if rule_id in self.disabled_rule_ids:
            return False
        if self.enabled_rule_ids is not None and rule_id not in self.enabled_rule_ids:
            return False
        if self.category_filter is not None and category not in self.category_filter:
            return False
        if self.target_dbms:
            scope_upper = [d.upper() for d in dbms_scope]
            if "ANY" not in scope_upper and self.target_dbms.upper() not in scope_upper:
                return False
        return True
