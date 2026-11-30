"""Core RuleEngine implementation for the SQLShield Detection Subsystem.

Coordinates text normalization, rule evaluation, severity prioritization,
and structured evidence reporting in an isolated, deterministic execution environment.
"""

import time
from typing import Any

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.normalization import RuleNormalizer
from ml.src.rules.rule_base import RuleMatch, Severity
from ml.src.rules.rule_config import RuleEngineConfig
from ml.src.rules.rule_registry import RuleRegistry, default_registry
from ml.src.rules.rule_result import EngineResult


class RuleEngine:
    """Deterministic Rule-Based SQL Injection Detection Engine.

    Evaluates input strings against registered security rules to identify
    SQL injection attack patterns, evasion techniques, and suspicious structures.
    Does NOT connect to any database or execute submitted input.
    """

    VERSION: str = "1.0.0"

    def __init__(
        self,
        config: RuleEngineConfig | None = None,
        registry: RuleRegistry | None = None,
    ) -> None:
        self.config = config or RuleEngineConfig()
        self.registry = registry or default_registry
        self.normalizer = RuleNormalizer(max_decode_depth=self.config.bounded_decode_depth)

    def analyze(
        self,
        input_text: str | None,
        input_id: str | None = None,
        dbms_context: str | None = None,
    ) -> EngineResult:
        """Analyze a single input string for SQL injection patterns.

        Args:
            input_text: Raw SQL-like input text to evaluate.
            input_id: Optional identifier for tracking or correlating requests.
            dbms_context: Optional DBMS name (e.g. 'MYSQL', 'POSTGRESQL') to scope rules.

        Returns:
            EngineResult containing match details, highest severity, and execution timing.
        """
        start_time = time.perf_counter()

        # Handle null, non-string, or empty input safely
        if input_text is None:
            raw_text = ""
        elif not isinstance(input_text, str):
            raw_text = str(input_text)
        else:
            raw_text = input_text

        input_len = len(raw_text)

        # Enforce max input length to avoid catastrophic regex backtracking
        if input_len > self.config.max_input_length:
            raw_text = raw_text[: self.config.max_input_length]

        # Early exit for empty or whitespace-only strings
        if not raw_text.strip():
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return EngineResult(
                input_id=input_id,
                has_matches=False,
                match_count=0,
                matches=[],
                highest_severity=None,
                execution_time_ms=elapsed_ms,
                engine_version=self.VERSION,
                input_length=input_len,
            )

        # 1. Normalize text if enabled
        if self.config.enable_normalization:
            norm_view = self.normalizer.normalize(raw_text)
            normalized_text = norm_view.normalized
        else:
            normalized_text = raw_text

        target_dbms = dbms_context or self.config.target_dbms
        context: dict[str, Any] = {"dbms": target_dbms}

        # 2. Iterate through candidate rules
        all_matches: list[RuleMatch] = []
        highest_sev: Severity | None = None

        for rule in self.registry.get_all():
            if not rule.enabled:
                continue

            if not self.config.is_rule_active(rule.rule_id, rule.category, rule.dbms_scope):
                continue

            if not rule.is_applicable_for_dbms(target_dbms):
                continue

            try:
                rule_matches = rule.evaluate(
                    raw_text=raw_text,
                    normalized_text=normalized_text,
                    context=context,
                )
            except Exception:
                # A skipped failing rule is not evidence of a clean analysis.
                # The hybrid adapter converts this sanitized failure to ERROR,
                # which prevents the gateway from granting protected execution.
                raise RuntimeError("Rule evaluation unavailable.") from None

            for match in rule_matches:
                # Filter by min_severity if configured
                if self.config.min_severity and match.severity < self.config.min_severity:
                    continue

                # Sanitize matched_text snippet if configured
                sanitized_text = EvidenceExtractor.sanitize_snippet(
                    match.matched_text,
                    max_length=self.config.max_evidence_snippet_length,
                    redact_sensitive=self.config.redact_sensitive_evidence,
                )

                if sanitized_text != match.matched_text:
                    match = RuleMatch(
                        rule_id=match.rule_id,
                        rule_name=match.rule_name,
                        category=match.category,
                        severity=match.severity,
                        confidence=match.confidence,
                        matched_pattern=match.matched_pattern,
                        evidence_summary=match.evidence_summary,
                        start_offset=match.start_offset,
                        end_offset=match.end_offset,
                        matched_text=sanitized_text,
                        dbms_scope=match.dbms_scope,
                        recommendation=match.recommendation,
                    )

                all_matches.append(match)

                if highest_sev is None or match.severity > highest_sev:
                    highest_sev = match.severity

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        return EngineResult(
            input_id=input_id,
            has_matches=len(all_matches) > 0,
            match_count=len(all_matches),
            matches=all_matches,
            highest_severity=highest_sev,
            execution_time_ms=elapsed_ms,
            engine_version=self.VERSION,
            input_length=input_len,
        )

    def analyze_batch(
        self,
        inputs: list[str],
        input_ids: list[str] | None = None,
        dbms_context: str | None = None,
    ) -> list[EngineResult]:
        """Analyze a list of input strings sequentially.

        Args:
            inputs: List of input strings.
            input_ids: Optional list of corresponding identifiers.
            dbms_context: Optional target DBMS family.

        Returns:
            List of EngineResult objects corresponding to each input.
        """
        results: list[EngineResult] = []
        for idx, text in enumerate(inputs):
            inp_id = input_ids[idx] if (input_ids and idx < len(input_ids)) else f"input-{idx}"
            results.append(self.analyze(text, input_id=inp_id, dbms_context=dbms_context))
        return results
