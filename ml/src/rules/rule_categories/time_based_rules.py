"""Time-Based Blind SQL Injection Detection Rules.

Detects sleep and benchmark functions (SLEEP, BENCHMARK, WAITFOR DELAY, pg_sleep, GET_LOCK)
used to extract confidential data bit-by-bit through response latency side channels.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class TimeBasedRule(BaseRule):
    """Detects time-delay functions across multiple DBMS platforms.
    
    Identifies sleep, delay, and heavy computation primitives used in blind attacks.
    """

    rule_id = "RULE-SQLI-005"
    rule_name = "Time-Based Blind Injection Delay Primitives"
    category = RuleCategory.TIME_BASED
    severity = Severity.CRITICAL
    confidence = 0.95
    description = (
        "Detects suspicious time-delay functions (e.g., SLEEP, pg_sleep, WAITFOR DELAY, "
        "BENCHMARK, GET_LOCK) used in time-based blind SQL injection."
    )
    dbms_scope = ["ANY"]

    # Sleep functions: SLEEP(n), pg_sleep(n)
    _SLEEP_FUNC = re.compile(r"(?i)\b(?:pg_sleep|sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)")
    # Benchmark: BENCHMARK(iterations, expression)
    _BENCHMARK_FUNC = re.compile(r"(?i)\bBENCHMARK\s*\(\s*\d+\s*,\s*[^)]+\)")
    # MSSQL WAITFOR DELAY '0:0:5'
    _WAITFOR_DELAY = re.compile(r"(?i)\bWAITFOR\s+DELAY\s+'[^']+'")
    # MySQL GET_LOCK('lock_name', timeout) used in sleep2getlock tamper
    _GET_LOCK_FUNC = re.compile(r"(?i)\bGET_LOCK\s*\(\s*['\"][^'\"]*['\"]\s*,\s*\d+\s*\)")

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        for text, source in [(normalized_text, "normalized"), (raw_text, "raw")]:
            for pattern, pat_desc in [
                (self._SLEEP_FUNC, "Time delay function call (e.g. SLEEP, pg_sleep)"),
                (self._WAITFOR_DELAY, "MSSQL WAITFOR DELAY statement"),
                (self._BENCHMARK_FUNC, "Heavy computational delay (BENCHMARK)"),
                (self._GET_LOCK_FUNC, "MySQL lock-based delay primitive (GET_LOCK)"),
            ]:
                m = pattern.search(text)
                if m:
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)

                    match = self.create_match(
                        matched_pattern=pat_desc,
                        evidence_summary=f"Detected time-based delay primitive '{snippet}' in {source} input.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Block requests invoking sleep/delay routines and audit affected endpoints.",
                    )
                    matches.append(match)
                    return matches

        return matches
