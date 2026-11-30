"""Evidence Consolidation and Signal Fusion for the SQLShield Hybrid Detection Engine.

Merges, deduplicates, and classifies detection signals from ML predictions and
rule matches into primary, supporting, and conflicting evidence.
"""

from typing import Any, Dict, List, Optional, Set

from ml.src.hybrid.policy_config import PolicyConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    MLDetectionResult,
    MergedEvidence,
    RuleDetectionResult,
)


class EvidenceMerger:
    """Consolidates and contextualizes detection evidence from ML and Rule components.
    
    Prevents double-counting of overlapping tokens, detects conflicting signals,
    and identifies deterministic policy override candidates.
    """

    def __init__(self, policy_config: Optional[PolicyConfig] = None) -> None:
        self.policy_config = policy_config or PolicyConfig()

    def merge(
        self,
        ml_result: MLDetectionResult,
        rule_result: RuleDetectionResult,
    ) -> MergedEvidence:
        """Consolidate evidence across ML and Rule detection outputs.
        
        Args:
            ml_result: Output from MLModelAdapter.
            rule_result: Output from RuleEngineAdapter.
            
        Returns:
            MergedEvidence containing categorized signals, consolidated spans, and override status.
        """
        primary_signals: List[str] = []
        supporting_signals: List[str] = []
        conflicting_signals: List[str] = []
        snippets: List[str] = []
        consolidated_spans: List[Dict[str, Any]] = []

        has_override = False
        override_reason: Optional[str] = None

        # 1. Process Rule Matches and Spans
        if rule_result.status == ComponentStatus.AVAILABLE and rule_result.match_count > 0:
            # Sort matches by severity rank descending
            raw_spans = []
            for match in rule_result.matches:
                rule_id = match.get("rule_id", "UNKNOWN")
                rule_name = match.get("rule_name", "Unknown Rule")
                sev = match.get("severity", "INFO")
                conf = match.get("confidence", 0.0)
                snippet = match.get("matched_text", "")

                if snippet and snippet not in snippets:
                    snippets.append(snippet)

                start_off = match.get("start_offset")
                end_off = match.get("end_offset")
                if start_off is not None and end_off is not None:
                    raw_spans.append({
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "severity": sev,
                        "start": start_off,
                        "end": end_off,
                        "text": snippet,
                    })

                # Check for high-severity deterministic override
                if (
                    self.policy_config.enable_high_severity_override
                    and rule_id in self.policy_config.override_rule_ids
                    and conf >= self.policy_config.override_min_confidence
                ):
                    has_override = True
                    override_reason = (
                        f"Deterministic high-severity override triggered by {rule_id} "
                        f"({rule_name}) with confidence {conf:.2f}."
                    )

                # Classify signal
                signal_desc = f"{rule_id} [{sev}]: {rule_name}"
                if sev in ["CRITICAL", "HIGH"]:
                    primary_signals.append(signal_desc)
                else:
                    supporting_signals.append(signal_desc)

            consolidated_spans = self._deduplicate_spans(raw_spans)

        # 2. Process ML Signals
        if ml_result.status == ComponentStatus.AVAILABLE:
            p_val = ml_result.malicious_probability
            tau = ml_result.operating_threshold

            if p_val >= 0.85:
                primary_signals.append(
                    f"ML Model ({ml_result.model_id}) assigns high malicious probability: {p_val:.4f} (threshold: {tau:.2f})"
                )
            elif p_val >= tau:
                supporting_signals.append(
                    f"ML Model ({ml_result.model_id}) indicates elevated risk: {p_val:.4f} (threshold: {tau:.2f})"
                )
            else:
                supporting_signals.append(
                    f"ML Model ({ml_result.model_id}) indicates low probability: {p_val:.4f} (< threshold: {tau:.2f})"
                )

        # 3. Detect Conflicting Signals
        if (
            ml_result.status == ComponentStatus.AVAILABLE
            and rule_result.status == ComponentStatus.AVAILABLE
        ):
            p_val = ml_result.malicious_probability
            has_rules = rule_result.match_count > 0

            # Conflict Case 1: ML predicts high attack probability (>0.80), but NO rules triggered
            if p_val >= 0.80 and not has_rules:
                conflicting_signals.append(
                    f"ML reports high attack probability ({p_val:.4f}) but no deterministic signature matched."
                )

            # Conflict Case 2: Rule triggered with HIGH/CRITICAL, but ML probability is very low (<0.10)
            if has_rules and p_val < 0.10 and rule_result.highest_severity in ["CRITICAL", "HIGH"]:
                conflicting_signals.append(
                    f"High-severity rule {rule_result.matched_rule_ids} triggered, but ML probability is low ({p_val:.4f})."
                )

        # 4. Handle Component Degradations
        if ml_result.status != ComponentStatus.AVAILABLE:
            conflicting_signals.append(f"ML Component status: {ml_result.status.value}")
        if rule_result.status != ComponentStatus.AVAILABLE:
            conflicting_signals.append(f"Rule Component status: {rule_result.status.value}")

        return MergedEvidence(
            primary_signals=primary_signals,
            supporting_signals=supporting_signals,
            conflicting_signals=conflicting_signals,
            evidence_snippets=snippets,
            matched_spans=consolidated_spans,
            has_override=has_override,
            override_reason=override_reason,
        )

    @staticmethod
    def _deduplicate_spans(spans: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Merge overlapping or fully contained character spans to prevent double-counting."""
        if not spans:
            return []

        # Sort by start offset ascending, then span length descending
        sorted_spans = sorted(spans, key=lambda s: (s["start"], -(s["end"] - s["start"])))
        merged: List[Dict[str, Any]] = []

        for current in sorted_spans:
            if not merged:
                merged.append(current)
                continue

            prev = merged[-1]
            # Check overlap or containment
            if current["start"] <= prev["end"]:
                # If current extends past prev, extend prev end
                if current["end"] > prev["end"]:
                    prev["end"] = current["end"]
                # Append rule ID if different
                if current["rule_id"] not in prev["rule_id"]:
                    prev["rule_id"] = f"{prev['rule_id']}+{current['rule_id']}"
            else:
                merged.append(current)

        return merged
