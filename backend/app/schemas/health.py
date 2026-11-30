"""Health and Readiness Check Pydantic Schemas."""

from datetime import datetime

from pydantic import BaseModel, Field


class ComponentStatus(BaseModel):
    """Status details for an individual system component."""

    status: str = Field(..., description="Component status: available, degraded, or unavailable")
    details: str | None = Field(None, description="Diagnostic details or error message")


class ComponentReadinessStatus(BaseModel):
    """Readiness status for an individual detection engine component."""

    status: str = Field(..., description="Component status: available, degraded, or unavailable")
    required: bool = Field(..., description="Whether this component is strictly required for core detection")
    details: str | None = Field(None, description="Diagnostic message or model identifier")


class HealthResponse(BaseModel):
    """System health / liveness check response."""

    status: str = Field(..., description="Overall platform status (healthy or degraded)")
    version: str = Field(..., description="Application version")
    environment: str = Field(..., description="Current running environment")
    database_connected: bool = Field(default=False, description="True if database responds to ping")
    timestamp: datetime = Field(..., description="Server timestamp in UTC")
    components: dict[str, ComponentStatus] = Field(
        default_factory=dict, description="Component status map"
    )


class ReadinessResponse(BaseModel):
    """Detailed platform readiness probe response."""

    status: str = Field(..., description="Readiness status: ready, degraded, or not_ready")
    ready: bool = Field(..., description="True if all required detection components are operational")
    timestamp: datetime = Field(..., description="Server timestamp in UTC")
    components: dict[str, ComponentReadinessStatus] = Field(
        ..., description="Granular readiness map for ML, Rules, Hybrid, Anomaly, and SHAP"
    )
