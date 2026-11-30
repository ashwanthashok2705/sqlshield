"""SHAP Explainability Request and Response Schemas."""


from pydantic import BaseModel, Field, field_validator


class ExplainRequest(BaseModel):
    """On-demand SHAP query explanation request payload."""

    query: str = Field(
        ...,
        min_length=1,
        max_length=8192,
        description="SQL query string to explain via SHAP LinearExplainer",
        examples=["' UNION SELECT null, username, password FROM administrators --"],
    )
    top_k: int = Field(
        default=10,
        ge=1,
        le=50,
        description="Number of top positive and negative features to extract",
    )

    @field_validator("query")
    @classmethod
    def validate_query_not_empty(cls, v: str) -> str:
        """Reject empty or whitespace-only queries."""
        if not v or not v.strip():
            raise ValueError("Query string cannot be empty or solely whitespace.")
        return v


class FeatureAttributionSchema(BaseModel):
    """Attribution contribution of an individual feature."""

    feature_name: str = Field(..., description="Feature column identifier (token, n-gram, or structural metric)")
    feature_value: float = Field(..., description="Observed raw or TF-IDF numerical value in the query")
    shap_value: float = Field(..., description="Additive Shapley attribution on the linear decision margin")
    direction: str = Field(..., description="'push_malicious' if shap_value > 0 else 'push_benign'")
    contribution: str | None = Field(default=None, description="Alias for direction: 'positive' or 'negative'")


class ExplainResponse(BaseModel):
    """Detailed SHAP feature attribution and natural language explanation response."""

    query: str = Field(..., description="Evaluated query string")
    predicted_class: int = Field(..., description="Champion model predicted class (0: Benign, 1: Malicious)")
    malicious_probability: float = Field(..., description="Calibrated probability P(y=1|x) from champion model")
    explained_target: str = Field(
        default="uncalibrated_ensemble_decision_margin",
        description="Explicit entity explained by SHAP values (f_bar(x) = w_bar.T @ x + b_bar)",
    )
    decision_margin: float = Field(..., description="Uncalibrated linear decision margin value")
    base_value: float = Field(..., description="Expected baseline decision margin E_bg[f_bar(x)] over background dataset")
    additivity_delta: float = Field(..., description="Additivity error |sum(phi) + base_value - decision_margin|")
    top_positive_features: list[FeatureAttributionSchema] = Field(
        default_factory=list, description="Top features shifting margin towards malicious class"
    )
    top_negative_features: list[FeatureAttributionSchema] = Field(
        default_factory=list, description="Top features shifting margin towards benign class"
    )
    human_readable_explanation: str = Field(..., description="Human-understandable summary of key drivers")
    status: str = Field(..., description="Component status: AVAILABLE, DEGRADED, ERROR")
    inference_time_ms: float = Field(..., description="Explanation generation latency in milliseconds")
    semantics_note: str = Field(
        default=(
            "SHAP values explain additive shifts in the uncalibrated ensemble linear decision margin "
            "f_bar(x) = w_bar.T @ x + b_bar, not calibrated probability points directly. Positive values push margin "
            "towards malicious; negative values push margin towards benign. Calibrated prediction probability and "
            "classification verdict remain solely determined by the Phase 4 CalibratedClassifierCV champion model."
        ),
        description="Formal mathematical semantics statement",
    )
    actual_decision: str | None = Field(default=None, description="Alias for predicted class: MALICIOUS or BENIGN")
    calibrated_probability: float | None = Field(default=None, description="Alias for malicious_probability")
    explained_output_type: str | None = Field(default=None, description="Alias for explained_target")
    shap_decision_margin: float | None = Field(default=None, description="Alias for decision_margin")
    human_readable_summary: str | None = Field(default=None, description="Alias for human_readable_explanation")
