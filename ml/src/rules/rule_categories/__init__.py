"""Rule Categories package for SQLShield Rule-Based Detection Engine.

Exposes standard rule classes and provides auto-registration helper.
"""

from ml.src.rules.rule_categories.comment_rules import (
    CommentInjectionRule,
    InlineCommentObfuscationRule,
)
from ml.src.rules.rule_categories.dbms_specific_rules import (
    MSSQLSpecificRule,
    MySQLSpecificRule,
    OracleSpecificRule,
    PostgreSQLSpecificRule,
)
from ml.src.rules.rule_categories.encoding_rules import EncodingObfuscationRule
from ml.src.rules.rule_categories.error_based_rules import ErrorBasedRule
from ml.src.rules.rule_categories.stacked_query_rules import StackedQueriesRule
from ml.src.rules.rule_categories.suspicious_structure_rules import (
    QuoteParenthesisEscapeRule,
    SuspiciousFunctionNestingRule,
)
from ml.src.rules.rule_categories.tautology_rules import (
    BooleanTautologyRule,
    LikeTautologyRule,
)
from ml.src.rules.rule_categories.time_based_rules import TimeBasedRule
from ml.src.rules.rule_categories.union_rules import UnionSelectRule
from ml.src.rules.rule_registry import RuleRegistry, default_registry

ALL_STANDARD_RULE_CLASSES = [
    BooleanTautologyRule,
    LikeTautologyRule,
    UnionSelectRule,
    CommentInjectionRule,
    InlineCommentObfuscationRule,
    StackedQueriesRule,
    TimeBasedRule,
    ErrorBasedRule,
    EncodingObfuscationRule,
    MySQLSpecificRule,
    MSSQLSpecificRule,
    OracleSpecificRule,
    PostgreSQLSpecificRule,
    QuoteParenthesisEscapeRule,
    SuspiciousFunctionNestingRule,
]


def register_all_standard_rules(registry: RuleRegistry) -> None:
    """Instantiate and register all standard catalog rules into the given registry."""
    for rule_cls in ALL_STANDARD_RULE_CLASSES:
        # Avoid duplicate registration if already present
        if registry.get(rule_cls.rule_id) is None:
            registry.register(rule_cls())


# Populate the global default registry automatically
register_all_standard_rules(default_registry)
