"""Model and Detection Engine Metadata Schemas."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ModelMetadataSchema(BaseModel):
    """Architecture and validation metadata for a platform detection component."""

    model_config = ConfigDict(protected_namespaces=())

    model_name: str = Field(..., description="Official model or subsystem name")
    model_version: str = Field(..., description="Semantic version of model artifact")
    model_type: str = Field(..., description="Algorithm or architectural family")
    description: str = Field(..., description="Technical summary of component role")
    training_dataset: str | None = Field(default=None, description="Training dataset reference partition")
    feature_dimension: int | None = Field(default=None, description="Feature space dimensionality")
    operating_threshold: float | None = Field(default=None, description="Tuned operating decision threshold")
    status: str = Field(..., description="Operational status: AVAILABLE, DEGRADED, UNAVAILABLE")
    metrics: dict[str, Any] | None = Field(default=None, description="Key validation benchmarks and metrics")
    contamination: float | None = Field(default=None, description="Contamination parameter for anomaly detection")
    observation_mode: bool | None = Field(default=None, description="Observation mode flag")
    rule_count: int | None = Field(default=None, description="Total registered rules count")


class ModelInfoResponse(BaseModel):
    """Catalog of all active detection engines and machine learning models."""

    platform_version: str = Field(..., description="SQLShield platform version")
    components: dict[str, ModelMetadataSchema] = Field(
        ..., description="Subsystem metadata map for Supervised ML, Rules, Anomaly, and SHAP"
    )
    models: list[ModelMetadataSchema] | None = Field(
        default=None, description="List representation of platform models"
    )
