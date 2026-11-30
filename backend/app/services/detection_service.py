"""Detection Service Layer for SQLShield.

Orchestrates the lifecycle, prediction, batching, explainability, and metadata
extraction across all integrated machine learning and deterministic detection components.
"""

import json
import logging
import math
import os
import uuid
from datetime import UTC, datetime
from typing import Any, Optional

from backend.app.core.config import settings
from backend.app.core.request_logging import failure_diagnostics
from backend.app.schemas.detection import (
    AnomalyComponentResult,
    BatchDetectionResponse,
    BatchItemResult,
    DBMSContextEnum,
    DecisionEnum,
    DetectionResponse,
    MergedEvidenceSchema,
    MLComponentResult,
    RiskLevelEnum,
    RuleComponentResult,
    RuleMatchDetail,
)
from backend.app.schemas.explain import (
    ExplainResponse,
    FeatureAttributionSchema,
)
from backend.app.schemas.health import (
    ComponentReadinessStatus,
    ReadinessResponse,
)
from backend.app.schemas.models import (
    ModelInfoResponse,
    ModelMetadataSchema,
)
from backend.app.schemas.rules import (
    RuleCatalogResponse,
    RuleMetadataSchema,
)

logger = logging.getLogger("sqlshield.service")


class DetectionService:
    """Singleton service wrapping the Hybrid Detection Engine and SHAP Explainer."""

    _instance: Optional["DetectionService"] = None

    def __init__(self) -> None:
        self.hybrid_engine: Any = None
        self.shap_explainer: Any = None
        self._is_initialized: bool = False
        self._init_timestamp: datetime | None = None
        self._component_statuses: dict[str, ComponentReadinessStatus] = {}

    @classmethod
    def get_instance(cls) -> "DetectionService":
        """Get or create singleton service instance."""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def initialize(self) -> None:
        """Initialize all ML models, rule engines, and explainability components."""
        if self._is_initialized:
            return

        logger.info("Initializing SQLShield Detection Service components...")
        self._init_timestamp = datetime.now(UTC)

        # 1. Initialize Hybrid Engine (Supervised ML + Rules + Anomaly Adapter)
        hybrid_ready = False
        ml_ready = False
        rule_ready = False
        anomaly_ready = False

        try:
            from ml.src.hybrid.hybrid_engine import HybridDetectionEngine

            self.hybrid_engine = HybridDetectionEngine(enable_anomaly_detection=True)

            ml_avail = getattr(self.hybrid_engine.ml_adapter, "is_available", False)
            rule_avail = getattr(self.hybrid_engine.rule_adapter, "is_available", False)
            anomaly_avail = getattr(self.hybrid_engine.anomaly_adapter, "is_available", False)

            ml_ready = bool(ml_avail)
            rule_ready = bool(rule_avail)
            anomaly_ready = bool(anomaly_avail)
            hybrid_ready = ml_ready and rule_ready

            self._component_statuses["supervised_ml"] = ComponentReadinessStatus(
                status="available" if ml_ready else "unavailable",
                required=True,
                details="Calibrated Linear SVM (EXP-06-SVM-C1.0, tau=0.21, 15052 features)"
                if ml_ready
                else getattr(self.hybrid_engine.ml_adapter, "_init_error", "Model load failure"),
            )

            self._component_statuses["rule_engine"] = ComponentReadinessStatus(
                status="available" if rule_ready else "unavailable",
                required=True,
                details="Deterministic Rule Catalog (15 rules, 36 regex patterns, 9 categories)"
                if rule_ready
                else "Rule registry unavailable",
            )

            self._component_statuses["hybrid_engine"] = ComponentReadinessStatus(
                status="available" if hybrid_ready else "unavailable",
                required=True,
                details="Priority-Aware Soft-Max Risk Scorer & Policy Decision Engine"
                if hybrid_ready
                else "Hybrid engine requires both ML and Rule components",
            )

            self._component_statuses["isolation_forest"] = ComponentReadinessStatus(
                status="available" if anomaly_ready else "degraded",
                required=False,
                details="Isolation Forest Unsupervised Anomaly Detector (52 features, observation mode)"
                if anomaly_ready
                else "Anomaly detector unavailable; engine operating in hybrid observation fallback",
            )

        except Exception as exc:
            logger.error("Component initialization failed: %s", failure_diagnostics("initialize_hybrid"))
            self._component_statuses["supervised_ml"] = ComponentReadinessStatus(
                status="unavailable", required=True, details=str(exc)
            )
            self._component_statuses["rule_engine"] = ComponentReadinessStatus(
                status="unavailable", required=True, details=str(exc)
            )
            self._component_statuses["hybrid_engine"] = ComponentReadinessStatus(
                status="unavailable", required=True, details=str(exc)
            )
            self._component_statuses["isolation_forest"] = ComponentReadinessStatus(
                status="unavailable", required=False, details=str(exc)
            )

        # 2. Initialize SHAP Explainer (On-Demand Explainability)
        shap_ready = False
        try:
            from ml.src.explainability.shap_explainer import SQLShieldSHAPExplainer

            self.shap_explainer = SQLShieldSHAPExplainer()
            shap_ready = bool(getattr(self.shap_explainer, "is_available", False))

            self._component_statuses["shap_explainer"] = ComponentReadinessStatus(
                status="available" if shap_ready else "degraded",
                required=False,
                details="SHAP LinearExplainer on ensemble decision margin (exact additivity)"
                if shap_ready
                else getattr(self.shap_explainer, "_init_error", "SHAP artifacts unavailable"),
            )
        except Exception as exc:
            logger.warning("Component initialization failed: %s", failure_diagnostics("initialize_shap"))
            self._component_statuses["shap_explainer"] = ComponentReadinessStatus(
                status="degraded",
                required=False,
                details=f"SHAP explanation unavailable: {exc!s}",
            )

        self._is_initialized = True
        logger.info(
            "SQLShield Detection Service initialization complete: hybrid_ready=%s, shap_ready=%s",
            hybrid_ready,
            shap_ready,
        )

    def shutdown(self) -> None:
        """Gracefully release references and teardown components."""
        logger.info("Shutting down SQLShield Detection Service...")
        self.hybrid_engine = None
        self.shap_explainer = None
        self._is_initialized = False
        self._component_statuses.clear()

    @property
    def is_ready(self) -> bool:
        """Return True if all required detection components are operational."""
        if not self._is_initialized or self.hybrid_engine is None:
            return False
        return (
            self._component_statuses.get(
                "supervised_ml", ComponentReadinessStatus(status="unavailable", required=True)
            ).status
            == "available"
            and self._component_statuses.get(
                "rule_engine", ComponentReadinessStatus(status="unavailable", required=True)
            ).status
            == "available"
            and self._component_statuses.get(
                "hybrid_engine", ComponentReadinessStatus(status="unavailable", required=True)
            ).status
            == "available"
        )

    def get_readiness(self) -> ReadinessResponse:
        """Return granular readiness status of platform components."""
        ready = self.is_ready
        # Determine status string
        if ready:
            has_degraded = any(c.status == "degraded" for c in self._component_statuses.values())
            overall_status = "degraded" if has_degraded else "ready"
        else:
            overall_status = "not_ready"

        return ReadinessResponse(
            status=overall_status,
            ready=ready,
            timestamp=datetime.now(UTC),
            components=self._component_statuses,
        )

    def _map_hybrid_result_to_detection_response(self, result: Any, req_id: str) -> DetectionResponse:
        """Map internal HybridDetectionResult dataclass to API DetectionResponse schema."""
        # Calculate ML confidence as max(P, 1-P)
        p_mal = float(result.ml_result.malicious_probability)
        ml_conf = round(max(p_mal, 1.0 - p_mal), 4)

        ml_comp = MLComponentResult(
            model_id=result.ml_result.model_id,
            model_version=result.ml_result.model_version,
            predicted_class=result.ml_result.predicted_class,
            malicious_probability=round(p_mal, 6),
            confidence=ml_conf,
            operating_threshold=getattr(result.ml_result, "operating_threshold", 0.21),
            inference_time_ms=round(float(result.ml_result.inference_time_ms), 4),
            status=result.ml_result.status.value.lower()
            if hasattr(result.ml_result.status, "value")
            else str(result.ml_result.status).lower(),
            error_message="ML analysis unavailable." if result.ml_result.error_message else None,
            prediction=result.ml_result.predicted_class,
            probability=round(p_mal, 6),
        )

        rule_matches = []
        for m in result.rule_result.matches:
            if isinstance(m, dict):
                rule_matches.append(
                    RuleMatchDetail(
                        rule_id=m.get("rule_id", "UNKNOWN"),
                        rule_name=m.get("rule_name", "Unknown Rule"),
                        category=str(m.get("category", "UNKNOWN")),
                        severity=str(m.get("severity", "LOW")),
                        confidence=round(float(m.get("confidence", 1.0)), 4),
                        matched_pattern=m.get("matched_pattern", ""),
                        evidence_summary=m.get("evidence_summary", ""),
                        start_offset=m.get("start_offset"),
                        end_offset=m.get("end_offset"),
                        dbms_scope=list(m.get("dbms_scope", ["ANY"])),
                    )
                )
            else:
                rule_matches.append(
                    RuleMatchDetail(
                        rule_id=getattr(m, "rule_id", "UNKNOWN"),
                        rule_name=getattr(m, "rule_name", "Unknown Rule"),
                        category=m.category.value
                        if hasattr(m.category, "value")
                        else str(getattr(m, "category", "UNKNOWN")),
                        severity=m.severity.value
                        if hasattr(m.severity, "value")
                        else str(getattr(m, "severity", "LOW")),
                        confidence=round(float(getattr(m, "confidence", 1.0)), 4),
                        matched_pattern=getattr(m, "matched_pattern", ""),
                        evidence_summary=getattr(m, "evidence_summary", ""),
                        start_offset=getattr(m, "start_offset", None),
                        end_offset=getattr(m, "end_offset", None),
                        dbms_scope=list(getattr(m, "dbms_scope", ["ANY"])),
                    )
                )

        sev_val = result.rule_result.highest_severity
        highest_sev_str = sev_val.value if hasattr(sev_val, "value") else (str(sev_val) if sev_val else "NONE")

        rule_comp = RuleComponentResult(
            is_malicious=result.rule_result.match_count > 0,
            match_count=result.rule_result.match_count,
            highest_severity=highest_sev_str,
            rules_evaluated=getattr(result.rule_result, "rules_evaluated", 15),
            evaluation_time_ms=round(float(result.rule_result.execution_time_ms), 4),
            status=result.rule_result.status.value.lower()
            if hasattr(result.rule_result.status, "value")
            else str(result.rule_result.status).lower(),
            matches=rule_matches,
            error_message="Rule analysis unavailable." if result.rule_result.error_message else None,
            matched=result.rule_result.match_count > 0,
        )

        anomaly_comp = None
        if result.anomaly_result is not None:
            a_res = result.anomaly_result
            anomaly_comp = AnomalyComponentResult(
                model_id=getattr(a_res, "model_id", "isolation_forest_champion"),
                model_version=getattr(a_res, "model_version", "1.0.0"),
                is_anomaly=bool(getattr(a_res, "is_anomaly", False)),
                raw_score=round(float(getattr(a_res, "raw_score", 0.0)), 6),
                anomaly_score=round(float(getattr(a_res, "anomaly_score", 0.0)), 6),
                normalized_score=round(float(getattr(a_res, "normalized_score", 0.0)), 6),
                threshold=round(float(getattr(a_res, "threshold", 0.5)), 6),
                observation_mode=True,
                weight=0.0,
                inference_time_ms=round(float(getattr(a_res, "inference_time_ms", 0.0)), 4),
                status=a_res.status.value.lower()
                if hasattr(a_res.status, "value")
                else str(getattr(a_res, "status", "available")).lower(),
                top_deviating_features=getattr(a_res, "top_deviating_features", []),
                error_message="Anomaly analysis unavailable." if getattr(a_res, "error_message", None) else None,
            )

        evidence_comp = MergedEvidenceSchema(
            primary_signals=list(getattr(result.evidence, "primary_signals", [])),
            supporting_signals=list(getattr(result.evidence, "supporting_signals", [])),
            conflicting_signals=list(getattr(result.evidence, "conflicting_signals", [])),
            evidence_snippets=list(getattr(result.evidence, "evidence_snippets", [])),
            matched_spans=list(getattr(result.evidence, "matched_spans", [])),
            has_override=bool(getattr(result.evidence, "has_override", False)),
            override_reason=getattr(result.evidence, "override_reason", None),
            primary_indicators=list(getattr(result.evidence, "primary_signals", [])),
            supporting_indicators=list(getattr(result.evidence, "supporting_signals", [])),
            conflicting_indicators=list(getattr(result.evidence, "conflicting_signals", [])),
        )

        ts = result.timestamp
        if isinstance(ts, str):
            try:
                dt_val = datetime.fromisoformat(ts)
            except ValueError:
                dt_val = datetime.now(UTC)
        else:
            dt_val = datetime.now(UTC)

        return DetectionResponse(
            request_id=req_id,
            timestamp=dt_val,
            status="success",
            input_length=result.input_length,
            hybrid_risk_score=round(float(result.hybrid_risk_score), 2),
            risk_level=RiskLevelEnum(result.risk_level.value),
            decision=DecisionEnum(result.decision.value),
            decision_explanation=result.decision_explanation,
            is_blocked=result.is_blocked,
            ml_result=ml_comp,
            rule_result=rule_comp,
            anomaly_result=anomaly_comp,
            evidence=evidence_comp,
            total_latency_ms=round(float(result.total_latency_ms), 2),
            degraded_mode=result.degraded_mode,
            # Adapter warnings can embed raw exception text (paths, inputs, credentials).
            # Component status/error fields retain safe diagnostic context.
            warnings=["Detection components reported warnings; inspect component status."] if result.warnings else [],
            final_decision=DecisionEnum(result.decision.value),
            risk_score=round(float(result.hybrid_risk_score), 2),
            query_length=result.input_length,
        )

    def detect(
        self,
        query: str,
        dbms_context: DBMSContextEnum | None = None,
        request_id: str | None = None,
    ) -> DetectionResponse:
        """Perform hybrid detection analysis on a single SQL query string."""
        if not self._is_initialized or self.hybrid_engine is None:
            raise RuntimeError("Detection engine is not initialized.")

        req_id = request_id or str(uuid.uuid4())
        dbms_str = dbms_context.value if dbms_context else None

        # Execute hybrid engine analysis
        result = self.hybrid_engine.analyze(
            input_text=query,
            input_id=req_id,
            dbms_context=dbms_str,
        )

        return self._map_hybrid_result_to_detection_response(result, req_id)

    def detect_batch(
        self,
        queries: list[str],
        dbms_context: DBMSContextEnum | None = None,
        batch_id: str | None = None,
    ) -> BatchDetectionResponse:
        """Perform vectorized batch hybrid detection across multiple SQL queries."""
        if not self._is_initialized or self.hybrid_engine is None:
            raise RuntimeError("Detection engine is not initialized.")

        b_id = batch_id or str(uuid.uuid4())
        dbms_str = dbms_context.value if dbms_context else None

        start_time = datetime.now(UTC)
        results: list[BatchItemResult] = []
        valid_indices: list[int] = []
        valid_queries: list[str] = []

        # Validate each query individually to ensure robustness
        for idx, q in enumerate(queries):
            if not isinstance(q, str) or not q.strip():
                results.append(
                    BatchItemResult(
                        index=idx,
                        status="error",
                        detection=None,
                        data=None,
                        success=False,
                        error="Query must be a non-empty string.",
                    )
                )
            elif len(q) > settings.MAX_INPUT_LENGTH:
                results.append(
                    BatchItemResult(
                        index=idx,
                        status="error",
                        detection=None,
                        data=None,
                        success=False,
                        error=f"Query exceeds maximum character length of {settings.MAX_INPUT_LENGTH}.",
                    )
                )
            else:
                valid_indices.append(idx)
                valid_queries.append(q)

        # Execute batch engine inference for valid queries
        if valid_queries:
            sub_ids = [f"{b_id}_{idx}" for idx in valid_indices]
            batch_outputs = self.hybrid_engine.analyze_batch(
                inputs=valid_queries,
                input_ids=sub_ids,
                dbms_context=dbms_str,
            )
            if len(batch_outputs) != len(valid_queries):
                raise RuntimeError("Batch engine result count mismatch.")

            for idx, out in zip(valid_indices, batch_outputs):
                sub_id = out.input_id or f"{b_id}_{idx}"
                det_res = self._map_hybrid_result_to_detection_response(out, sub_id)
                results.append(
                    BatchItemResult(
                        index=idx,
                        status="success",
                        detection=det_res,
                        data=det_res,
                        success=True,
                        error=None,
                    )
                )

        # Restore strict input ordering
        results.sort(key=lambda item: item.index)
        total_ms = (datetime.now(UTC) - start_time).total_seconds() * 1000.0

        return BatchDetectionResponse(
            batch_id=b_id,
            total_queries=len(queries),
            processed_count=len(queries),
            successful_count=len(valid_queries),
            failed_count=len(queries) - len(valid_queries),
            total_latency_ms=round(total_ms, 2),
            results=results,
        )

    def explain(self, query: str, top_k: int = 10) -> ExplainResponse:
        """Generate on-demand SHAP explanation for a query."""
        if not self._is_initialized or self.shap_explainer is None:
            raise RuntimeError("SHAP explanation engine is not initialized.")

        if not getattr(self.shap_explainer, "is_available", False):
            raise RuntimeError("SHAP explanation service is currently degraded or unavailable.")

        res = self.shap_explainer.explain_query(query, top_k=top_k)

        top_pos = [
            FeatureAttributionSchema(
                feature_name=f.feature_name,
                feature_value=round(float(f.feature_value), 4),
                shap_value=round(float(f.shap_value), 6),
                direction=f.direction,
                contribution="positive",
            )
            for f in res.top_positive_features
        ]

        top_neg = [
            FeatureAttributionSchema(
                feature_name=f.feature_name,
                feature_value=round(float(f.feature_value), 4),
                shap_value=round(float(f.shap_value), 6),
                direction=f.direction,
                contribution="negative",
            )
            for f in res.top_negative_features
        ]

        p_mal = round(float(res.malicious_probability), 6)
        act_dec = "MALICIOUS" if res.predicted_class == 1 else "BENIGN"

        return ExplainResponse(
            query=res.raw_query,
            predicted_class=res.predicted_class,
            malicious_probability=p_mal,
            explained_target="uncalibrated_ensemble_decision_margin",
            decision_margin=round(float(res.decision_margin), 6),
            base_value=round(float(res.base_value), 6),
            additivity_delta=round(float(res.additivity_delta), 10),
            top_positive_features=top_pos,
            top_negative_features=top_neg,
            human_readable_explanation=res.human_readable_explanation,
            status=res.status.value.lower() if hasattr(res.status, "value") else str(res.status).lower(),
            inference_time_ms=round(float(res.inference_time_ms), 4),
            actual_decision=act_dec,
            calibrated_probability=p_mal,
            explained_output_type="uncalibrated_ensemble_decision_margin",
            shap_decision_margin=round(float(res.decision_margin), 6),
            human_readable_summary=res.human_readable_explanation,
        )

    def get_rules(self) -> RuleCatalogResponse:
        """Return safe public catalog metadata for all registered detection rules."""
        from ml.src.rules import default_registry

        rules_list = default_registry.get_all()
        schemas = [
            RuleMetadataSchema(
                rule_id=r.rule_id,
                rule_name=r.rule_name,
                category=r.category.value if hasattr(r.category, "value") else str(r.category),
                severity=r.severity.value if hasattr(r.severity, "value") else str(r.severity),
                confidence=round(float(r.confidence), 4),
                dbms_scope=list(r.dbms_scope),
                supported_dbms=list(r.dbms_scope),
                description=r.description,
                enabled=r.enabled,
                is_enabled=r.enabled,
            )
            for r in rules_list
        ]
        enabled_count = sum(1 for r in schemas if r.enabled)
        return RuleCatalogResponse(
            total_rules=len(schemas),
            enabled_rules=enabled_count,
            rules=schemas,
        )

    def get_models(self) -> ModelInfoResponse:
        """Return architecture and benchmark metadata for all platform components."""
        # Load validation metrics from champion model metadata artifact if present
        meta_path = os.path.join("ml", "artifacts", "models", "champion_model_metadata.json")
        ml_metrics = None
        if os.path.exists(meta_path):
            try:
                with open(meta_path, encoding="utf-8") as f:
                    meta_json = json.load(f)
                    val_m = meta_json.get("validation_metrics", {})
                    test_m = meta_json.get("held_out_test_metrics", {})
                    ml_metrics = {
                        "validation_accuracy": round(val_m.get("accuracy", 0.0), 4),
                        "validation_f1": round(val_m.get("f1", 0.0), 4),
                        "validation_roc_auc": round(val_m.get("roc_auc", 0.0), 6),
                        "test_accuracy": round(test_m.get("accuracy", 0.0), 4),
                        "test_f1": round(test_m.get("f1", 0.0), 4),
                    }
            except Exception:
                logger.warning("Could not read champion metadata: %s", failure_diagnostics("read_metadata"))

        components = {
            "supervised_ml": ModelMetadataSchema(
                model_name="Supervised SQLi Detector (Linear SVM Champion)",
                model_version="1.0.0",
                model_type="CalibratedClassifierCV (LinearSVC base)",
                description="Primary probabilistic detector trained on n-gram and structural syntax features",
                training_dataset="Dataset A (44,665 balanced queries)",
                feature_dimension=15052,
                operating_threshold=0.21,
                status=self._component_statuses.get(
                    "supervised_ml", ComponentReadinessStatus(status="unavailable", required=True)
                ).status.lower(),
                metrics=ml_metrics,
            ),
            "rule_engine": ModelMetadataSchema(
                model_name="Deterministic SQLi Rule Engine",
                model_version="1.0.0",
                model_type="Multi-Pattern Regex & AST-Normalizing Rule Engine",
                description="Deterministic pattern matching covering 9 injection categories and 4 major DBMSs",
                training_dataset="Expert security rules catalog & Dataset D diagnostic targets",
                feature_dimension=36,
                operating_threshold=None,
                rule_count=15,
                status=self._component_statuses.get(
                    "rule_engine", ComponentReadinessStatus(status="unavailable", required=True)
                ).status.lower(),
                metrics={"rule_count": 15, "category_count": 9, "compiled_patterns": 36},
            ),
            "hybrid_engine": ModelMetadataSchema(
                model_name="Intelligent Hybrid Risk Engine",
                model_version="1.0.0",
                model_type="Fused Probabilistic and Deterministic Risk Scorer",
                description="Authoritative Phase 6 risk scoring and policy verdict engine",
                training_dataset="Tuned on Dataset A validation set",
                operating_threshold=None,
                status=self._component_statuses.get(
                    "hybrid_engine", ComponentReadinessStatus(status="unavailable", required=True)
                ).status.lower(),
                metrics={
                    "fusion_method": "maximum_signal_plus_bonuses",
                    "base": "max(100 * malicious_probability, rule_score)",
                    "synergy_factor": 0.15,
                    "synergy_cap": 15.0,
                    "category_weight": 0.15,
                    "category_bonus_per_extra": 15.0,
                    "category_bonus_cap": 30.0,
                    "score_min": 0.0,
                    "score_max": 100.0,
                    "anomaly_weight": 0.0,
                    "decision_thresholds": {"monitor": 20.0, "review": 40.0, "block": 70.0},
                    "risk_category_boundaries": [20.0, 50.0, 75.0],
                },
            ),
            "isolation_forest": ModelMetadataSchema(
                model_name="Unsupervised Anomaly Detector (Isolation Forest)",
                model_version="1.0.0",
                model_type="Unsupervised Ensemble Tree Isolation Anomaly Detector",
                description="Out-of-distribution detector operating in passive observation mode",
                training_dataset="Benign SQL traffic subset (nu=0.05 contamination)",
                feature_dimension=52,
                operating_threshold=self._anomaly_operating_threshold(),
                contamination=0.05,
                observation_mode=True,
                status=self._component_statuses.get(
                    "isolation_forest", ComponentReadinessStatus(status="unavailable", required=False)
                ).status.lower(),
                metrics={"n_estimators": 100, "contamination": 0.05, "mode": "observation_only"},
            ),
            "shap_explainer": ModelMetadataSchema(
                model_name="SHAP Linear Explainer",
                model_version="1.0.0",
                model_type="Exact Additive Shapley Feature Attribution on Linear Ensemble Margin",
                description="Explains uncalibrated linear surrogate decision margin with zero approximation error",
                training_dataset="Stratified training partition sample (N=300 background queries)",
                feature_dimension=15052,
                operating_threshold=None,
                status=self._component_statuses.get(
                    "shap_explainer", ComponentReadinessStatus(status="unavailable", required=False)
                ).status.lower(),
                metrics={"additivity_error": "< 1e-14", "background_samples": 300},
            ),
        }

        models_list = list(components.values())
        return ModelInfoResponse(
            platform_version="1.0.0",
            components=components,
            models=models_list,
        )

    def _anomaly_operating_threshold(self) -> float | None:
        """Describe the live detector without loading artifacts or guessing a value."""
        adapter = getattr(self.hybrid_engine, "anomaly_adapter", None)
        if adapter is None or not adapter.is_available:
            return None
        threshold = getattr(adapter.detector, "threshold_", None)
        if type(threshold) not in (float, int) or not math.isfinite(threshold):
            return None
        return float(threshold)


def get_detection_service() -> DetectionService:
    """Dependency provider yielding the singleton DetectionService."""
    return DetectionService.get_instance()
