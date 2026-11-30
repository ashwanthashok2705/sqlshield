"""Decision Engine for the SQLShield Hybrid Detection Subsystem.

Evaluates hybrid risk scores, deterministic high-severity overrides, and evidence
to formulate final defensive recommendations (ALLOW, MONITOR, REVIEW, BLOCK) with
clear explainability.
"""

from typing import List, Optional, Tuple

from ml.src.hybrid.policy_config import PolicyConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    Decision,
    MLDetectionResult,
    MergedEvidence,
    RuleDetectionResult,
)


class DecisionEngine:
    """Applies defensive decision policies to hybrid risk assessments.
    
    Translates continuous risk scores and discrete signature overrides into actionable
    verdicts accompanied by human-readable rationales.
    """

    def __init__(self, policy_config: Optional[PolicyConfig] = None) -> None:
        self.policy_config = policy_config or PolicyConfig()

    def evaluate_decision(
        self,
        risk_score: float,
        ml_result: MLDetectionResult,
        rule_result: RuleDetectionResult,
        evidence: MergedEvidence,
    ) -> Tuple[Decision, str, bool, List[str]]:
        """Determine the final action recommendation and rationale.
        
        Args:
            risk_score: Normalized hybrid risk score [0.0, 100.0].
            ml_result: Output from MLModelAdapter.
            rule_result: Output from RuleEngineAdapter.
            evidence: Consolidated MergedEvidence.
            
        Returns:
            Tuple of (decision, explanation, is_blocked, warnings).
        """
        warnings: List[str] = []
        ml_ok = ml_result.status == ComponentStatus.AVAILABLE
        rule_ok = rule_result.status == ComponentStatus.AVAILABLE

        # 1. Component Degradation Warning Flags
        if not ml_ok:
            warnings.append(f"ML component unavailable: {ml_result.error_message}")
        if not rule_ok:
            warnings.append(f"Rule component unavailable: {rule_result.error_message}")

        # 2. Total Failure Handling
        if not ml_ok and not rule_ok:
            warnings.append("Both ML and Rule detection components are unavailable.")
            explanation = (
                "REVIEW: System is in a critical degraded state. Both ML model and Rule engine "
                "failed to analyze this input. Input must be manually inspected or placed in quarantine."
            )
            return Decision.REVIEW, explanation, False, warnings

        # 3. Deterministic High-Severity Override Policy
        if evidence.has_override and evidence.override_reason:
            explanation = (
                f"BLOCK: {evidence.override_reason} "
                f"Hybrid risk score is {risk_score:.1f}. High-confidence signature match forces immediate blocking."
            )
            return Decision.BLOCK, explanation, True, warnings

        # 4. Score-Based Policy Mapping
        if risk_score >= self.policy_config.block_threshold:
            explanation = (
                f"BLOCK: Hybrid risk score of {risk_score:.1f} exceeds the blocking threshold "
                f"({self.policy_config.block_threshold:.1f}). "
            )
            if rule_result.match_count > 0:
                explanation += f"Supported by rules {rule_result.matched_rule_ids} ({rule_result.highest_severity}). "
            if ml_ok and ml_result.malicious_probability >= ml_result.operating_threshold:
                explanation += f"Supported by ML model probability of {ml_result.malicious_probability:.4f}."
            return Decision.BLOCK, explanation.strip(), True, warnings

        elif risk_score >= self.policy_config.monitor_threshold:
            explanation = (
                f"REVIEW: Hybrid risk score of {risk_score:.1f} indicates elevated risk warranting "
                f"manual security review or challenge. "
            )
            if evidence.conflicting_signals:
                explanation += f"Conflicting signals: {'; '.join(evidence.conflicting_signals)}."
            elif ml_ok and ml_result.malicious_probability >= ml_result.operating_threshold:
                explanation += f"ML indicates suspicious pattern ({ml_result.malicious_probability:.4f}) without high-severity rule confirmation."
            return Decision.REVIEW, explanation.strip(), False, warnings

        elif risk_score >= self.policy_config.allow_threshold:
            explanation = (
                f"MONITOR: Hybrid risk score of {risk_score:.1f} falls in the observation band "
                f"({self.policy_config.allow_threshold:.1f}–{self.policy_config.monitor_threshold:.1f}). "
                f"Input allowed but logged for telemetry and audit analysis."
            )
            return Decision.MONITOR, explanation, False, warnings

        else:
            # Score < allow_threshold
            # Stricter check: if a rule matched (even low severity), do not blindly ALLOW without note
            if rule_result.match_count > 0:
                explanation = (
                    f"MONITOR: Low risk score ({risk_score:.1f}), but minor rule match {rule_result.matched_rule_ids} "
                    f"detected. Logged for telemetry."
                )
                return Decision.MONITOR, explanation, False, warnings

            explanation = (
                f"ALLOW: No malicious SQL injection signatures detected (score {risk_score:.1f} < "
                f"{self.policy_config.allow_threshold:.1f}). ML probability is nominal ({ml_result.malicious_probability:.4f})."
            )
            return Decision.ALLOW, explanation, False, warnings
