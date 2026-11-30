"""Decision policy and action configuration for the SQLShield Decision Engine.

Governs threshold mappings to ALLOW, MONITOR, REVIEW, and BLOCK actions,
as well as deterministic high-severity override rules.
"""

from dataclasses import dataclass, field
from typing import Set


@dataclass(frozen=True)
class PolicyConfig:
    """Configurable thresholds and rules governing final policy decisions.
    
    Attributes:
        allow_threshold: Scores strictly below this value yield ALLOW (if no rule flags).
        monitor_threshold: Scores below this value yield MONITOR.
        review_threshold: Scores below this value yield REVIEW.
        block_threshold: Scores at or above this value yield BLOCK.
        enable_high_severity_override: If True, specific CRITICAL rules can trigger BLOCK directly.
        override_rule_ids: Set of rule IDs eligible for deterministic override.
        override_min_confidence: Minimum rule confidence required to trigger override.
    """
    allow_threshold: float = 20.0
    monitor_threshold: float = 40.0
    review_threshold: float = 70.0
    block_threshold: float = 70.0
    enable_high_severity_override: bool = True
    override_rule_ids: Set[str] = field(
        default_factory=lambda: {
            "RULE-SQLI-002",  # UNION SELECT injection
            "RULE-SQLI-004",  # Stacked destructive commands (; DROP, ; DELETE)
            "RULE-SQLI-005",  # Time-based blind delay routines
            "RULE-SQLI-008",  # MySQL executable comments & filesystem writes
            "RULE-SQLI-009",  # MSSQL xp_cmdshell & ad-hoc procedures
            "RULE-SQLI-010",  # Oracle UTL_HTTP & out-of-band exfiltration
            "RULE-SQLI-011",  # PostgreSQL COPY FROM PROGRAM command execution
        }
    )
    override_min_confidence: float = 0.90

    def __post_init__(self) -> None:
        if not (0.0 <= self.allow_threshold <= self.monitor_threshold <= self.review_threshold <= 100.0):
            raise ValueError(
                f"Thresholds must be monotonic: 0 <= allow ({self.allow_threshold}) "
                f"<= monitor ({self.monitor_threshold}) <= review ({self.review_threshold}) <= 100"
            )
