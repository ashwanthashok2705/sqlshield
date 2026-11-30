"""Rule Registry for the SQLShield Rule-Based Detection Engine.

Manages registration, indexing, lookup, and metadata retrieval for all detection rules.
Guarantees unique rule identifiers and prevents accidental collision or overwrite.
"""

from typing import Any, Dict, List, Optional

from ml.src.rules.rule_base import BaseRule, RuleCategory, Severity


class RuleRegistry:
    """Central repository of registered SQL injection detection rules.
    
    Ensures stable rule IDs, prevents duplicate registrations, and provides
    fast querying by ID, category, DBMS target, or severity.
    """

    def __init__(self) -> None:
        self._rules: Dict[str, BaseRule] = {}

    def register(self, rule: BaseRule) -> None:
        """Register a detection rule.
        
        Args:
            rule: Instance of a BaseRule subclass.
            
        Raises:
            ValueError: If a rule with the same rule_id is already registered.
            TypeError: If rule does not inherit from BaseRule.
        """
        if not isinstance(rule, BaseRule):
            raise TypeError(f"Rule must inherit from BaseRule, got {type(rule).__name__}")

        if rule.rule_id in self._rules:
            existing = self._rules[rule.rule_id]
            raise ValueError(
                f"Duplicate rule ID '{rule.rule_id}'. Already registered by "
                f"'{existing.rule_name}' ({existing.__class__.__name__}). "
                f"Cannot register '{rule.rule_name}' ({rule.__class__.__name__})."
            )

        self._rules[rule.rule_id] = rule

    def unregister(self, rule_id: str) -> bool:
        """Unregister a rule by ID. Returns True if removed, False if not found."""
        if rule_id in self._rules:
            del self._rules[rule_id]
            return True
        return False

    def get(self, rule_id: str) -> Optional[BaseRule]:
        """Retrieve a registered rule by ID."""
        return self._rules.get(rule_id)

    def get_all(self) -> List[BaseRule]:
        """Retrieve all registered rules sorted by rule_id."""
        return sorted(self._rules.values(), key=lambda r: r.rule_id)

    def get_by_category(self, category: RuleCategory) -> List[BaseRule]:
        """Retrieve all rules belonging to a specific category."""
        return [r for r in self.get_all() if r.category == category]

    def get_by_severity(self, severity: Severity) -> List[BaseRule]:
        """Retrieve all rules with a specific severity."""
        return [r for r in self.get_all() if r.severity == severity]

    def get_by_dbms(self, dbms: str) -> List[BaseRule]:
        """Retrieve all rules applicable to a specific DBMS or ANY."""
        return [r for r in self.get_all() if r.is_applicable_for_dbms(dbms)]

    def count(self) -> int:
        """Return total number of registered rules."""
        return len(self._rules)

    def clear(self) -> None:
        """Clear all registered rules."""
        self._rules.clear()

    def get_catalog_metadata(self) -> List[Dict[str, Any]]:
        """Return structured metadata for all registered rules for documentation."""
        return [r.get_metadata() for r in self.get_all()]


# Global default registry instance
default_registry = RuleRegistry()
