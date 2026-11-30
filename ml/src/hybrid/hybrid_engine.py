"""Unified Hybrid Detection Engine for SQLShield.

Coordinates Machine Learning probabilistic inference with Deterministic Rule-Based
detection to produce calibrated risk scores, explainable decisions, and audit evidence.
"""

from datetime import datetime, timezone
import time
from typing import List, Optional

from ml.src.hybrid.anomaly_adapter import AnomalyDetectorAdapter
from ml.src.hybrid.decision_engine import DecisionEngine
from ml.src.hybrid.evidence_merger import EvidenceMerger
from ml.src.hybrid.ml_adapter import MLModelAdapter
from ml.src.hybrid.policy_config import PolicyConfig
from ml.src.hybrid.risk_config import HybridRiskConfig
from ml.src.hybrid.risk_result import (
    ComponentStatus,
    Decision,
    HybridDetectionResult,
    RiskLevel,
)
from ml.src.hybrid.risk_scorer import HybridRiskScorer
from ml.src.hybrid.rule_adapter import RuleEngineAdapter
from ml.src.hybrid.version import __version__


class HybridDetectionEngine:
    """Intelligent Hybrid SQL Injection Detection Engine.
    
    Orchestrates the Phase 4 Calibrated Linear SVM model and Phase 5 Deterministic
    Rule Engine, synthesizing ML predictions and rule matches into an actionable,
    explainable security verdict. Operates Phase 7 Isolation Forest in observation mode.
    """

    def __init__(
        self,
        risk_config: Optional[HybridRiskConfig] = None,
        policy_config: Optional[PolicyConfig] = None,
        ml_adapter: Optional[MLModelAdapter] = None,
        rule_adapter: Optional[RuleEngineAdapter] = None,
        anomaly_adapter: Optional[AnomalyDetectorAdapter] = None,
        enable_anomaly_detection: bool = True,
    ) -> None:
        self.risk_config = risk_config or HybridRiskConfig()
        self.policy_config = policy_config or PolicyConfig()

        self.ml_adapter = ml_adapter or MLModelAdapter()
        self.rule_adapter = rule_adapter or RuleEngineAdapter(risk_config=self.risk_config)
        self.enable_anomaly_detection = enable_anomaly_detection
        if self.enable_anomaly_detection:
            self.anomaly_adapter = anomaly_adapter or AnomalyDetectorAdapter()
        else:
            self.anomaly_adapter = anomaly_adapter

        self.evidence_merger = EvidenceMerger(policy_config=self.policy_config)
        self.risk_scorer = HybridRiskScorer(config=self.risk_config)
        self.decision_engine = DecisionEngine(policy_config=self.policy_config)


    def analyze(
        self,
        input_text: Optional[str],
        input_id: Optional[str] = None,
        dbms_context: Optional[str] = None,
    ) -> HybridDetectionResult:
        """Perform hybrid detection analysis on a single SQL query string.
        
        Args:
            input_text: Raw SQL query text to evaluate.
            input_id: Optional tracking identifier.
            dbms_context: Optional target DBMS dialect.
            
        Returns:
            HybridDetectionResult with composite score, decision, and evidence.
        """
        start_time = time.perf_counter()
        now_iso = datetime.now(timezone.utc).isoformat()

        raw_str = "" if input_text is None else str(input_text)
        input_len = len(raw_str)

        # 1. Component Inferences
        ml_res = self.ml_adapter.predict(raw_str)
        rule_res = self.rule_adapter.evaluate(raw_str, dbms_context=dbms_context)

        # 1b. Anomaly Detection (Observation Mode)
        anomaly_res = None
        if self.enable_anomaly_detection and self.anomaly_adapter is not None:
            try:
                anomaly_res = self.anomaly_adapter.predict(raw_str)
            except Exception as exc:
                from ml.src.anomaly.anomaly_result import AnomalyDetectionResult
                anomaly_res = AnomalyDetectionResult(
                    model_id="ISO-FOREST-52F",
                    model_version="1.0.0",
                    raw_score=0.0,
                    anomaly_score=0.0,
                    normalized_score=0.0,
                    is_anomaly=False,
                    threshold=0.50,
                    inference_time_ms=0.0,
                    status=ComponentStatus.ERROR,
                    error_message=f"Anomaly adapter exception: {str(exc)}",
                )

        # 2. Evidence Consolidation
        evidence = self.evidence_merger.merge(ml_res, rule_res)

        # 3. Hybrid Risk Scoring
        risk_score = self.risk_scorer.calculate_score(ml_res, rule_res, evidence)
        risk_level = self.risk_scorer.map_risk_level(risk_score)

        # 4. Decision Policy Evaluation
        decision, explanation, is_blocked, warnings = self.decision_engine.evaluate_decision(
            risk_score, ml_res, rule_res, evidence
        )

        total_elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        degraded = (
            ml_res.status != ComponentStatus.AVAILABLE
            or rule_res.status != ComponentStatus.AVAILABLE
        )
        if anomaly_res is not None and anomaly_res.status != ComponentStatus.AVAILABLE:
            warnings.append(f"Anomaly detector degraded: {anomaly_res.error_message}")

        return HybridDetectionResult(
            input_id=input_id,
            input_length=input_len,
            timestamp=now_iso,
            engine_version=__version__,
            hybrid_risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            decision_explanation=explanation,
            is_blocked=is_blocked,
            ml_result=ml_res,
            rule_result=rule_res,
            evidence=evidence,
            total_latency_ms=total_elapsed_ms,
            degraded_mode=degraded,
            warnings=warnings,
            anomaly_result=anomaly_res,
        )

    def analyze_batch(
        self,
        inputs: List[str],
        input_ids: Optional[List[str]] = None,
        dbms_context: Optional[str] = None,
    ) -> List[HybridDetectionResult]:
        """Perform batch hybrid detection across multiple SQL queries.
        
        Utilizes vectorized ML batch transformation, sequential rule evaluation,
        and batch anomaly detection in observation mode.
        
        Args:
            inputs: List of SQL query strings.
            input_ids: Optional list of corresponding identifiers.
            dbms_context: Optional target DBMS dialect.
            
        Returns:
            List of HybridDetectionResult objects.
        """
        if not inputs:
            return []

        start_time = time.perf_counter()
        now_iso = datetime.now(timezone.utc).isoformat()

        # Batch ML inference
        ml_results = self.ml_adapter.predict_batch(inputs)
        # Batch Rule evaluation
        rule_results = self.rule_adapter.evaluate_batch(inputs, dbms_context=dbms_context)
        # Batch Anomaly evaluation (Observation Mode)
        if self.enable_anomaly_detection and self.anomaly_adapter is not None:
            try:
                anomaly_results = self.anomaly_adapter.predict_batch(inputs)
            except Exception as exc:
                from ml.src.anomaly.anomaly_result import AnomalyDetectionResult
                anomaly_results = [
                    AnomalyDetectionResult(
                        model_id="ISO-FOREST-52F",
                        model_version="1.0.0",
                        raw_score=0.0,
                        anomaly_score=0.0,
                        normalized_score=0.0,
                        is_anomaly=False,
                        threshold=0.50,
                        inference_time_ms=0.0,
                        status=ComponentStatus.ERROR,
                        error_message=f"Batch anomaly adapter exception: {str(exc)}",
                    )
                    for _ in inputs
                ]
        else:
            anomaly_results = [None] * len(inputs)


        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        per_query_ms = elapsed_ms / len(inputs)

        results: List[HybridDetectionResult] = []
        for idx, (raw_str, ml_res, rule_res, anom_res) in enumerate(
            zip(inputs, ml_results, rule_results, anomaly_results)
        ):
            inp_id = input_ids[idx] if (input_ids and idx < len(input_ids)) else f"input-{idx}"
            query_len = len("" if raw_str is None else str(raw_str))

            evidence = self.evidence_merger.merge(ml_res, rule_res)
            risk_score = self.risk_scorer.calculate_score(ml_res, rule_res, evidence)
            risk_level = self.risk_scorer.map_risk_level(risk_score)

            decision, explanation, is_blocked, warnings = self.decision_engine.evaluate_decision(
                risk_score, ml_res, rule_res, evidence
            )

            degraded = (
                ml_res.status != ComponentStatus.AVAILABLE
                or rule_res.status != ComponentStatus.AVAILABLE
            )
            if anom_res is not None and anom_res.status != ComponentStatus.AVAILABLE:
                warnings.append(f"Anomaly detector degraded: {anom_res.error_message}")

            results.append(
                HybridDetectionResult(
                    input_id=inp_id,
                    input_length=query_len,
                    timestamp=now_iso,
                    engine_version=__version__,
                    hybrid_risk_score=risk_score,
                    risk_level=risk_level,
                    decision=decision,
                    decision_explanation=explanation,
                    is_blocked=is_blocked,
                    ml_result=ml_res,
                    rule_result=rule_res,
                    evidence=evidence,
                    total_latency_ms=per_query_ms,
                    degraded_mode=degraded,
                    warnings=warnings,
                    anomaly_result=anom_res,
                )
            )

        return results
