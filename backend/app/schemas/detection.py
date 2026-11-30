"""SQL Injection Detection Request and Response Schemas."""

from typing import Any

from pydantic import BaseModel, Field, field_validator

from sqlshield_gateway.schemas import (
    AnomalyComponentResult,
    DBMSContextEnum,
    DecisionEnum,
    DetectionResponse,
    MergedEvidenceSchema,
    MLComponentResult,
    RiskLevelEnum,
    RuleComponentResult,
    RuleMatchDetail,
)

__all__ = [
    "AnomalyComponentResult",
    "DBMSContextEnum",
    "DecisionEnum",
    "DetectionResponse",
    "MergedEvidenceSchema",
    "MLComponentResult",
    "RiskLevelEnum",
    "RuleComponentResult",
    "RuleMatchDetail",
    "DetectionRequest",
    "BatchDetectionRequest",
    "BatchItemResult",
    "BatchDetectionResponse",
]


class DetectionRequest(BaseModel):
    """Single SQL query detection request payload."""

    query: str = Field(
        ...,
        min_length=1,
        max_length=8192,
        description="SQL query string or input parameter value to evaluate",
        examples=["' UNION SELECT null, username, password FROM administrators --"],
    )
    dbms: DBMSContextEnum | None = Field(
        default=None,
        description="Optional target DBMS dialect (e.g., MYSQL, POSTGRESQL, MSSQL, ORACLE, ANY)",
        examples=["MYSQL"],
    )
    dbms_context: DBMSContextEnum | None = Field(
        default=None,
        description="Alias for dbms parameter",
    )
    metadata: dict[str, Any] | None = Field(
        default=None,
        description="Optional client metadata (e.g. source_ip, endpoint, session_id)",
    )
    request_id: str | None = Field(
        default=None,
        description="Optional client-provided correlation or request tracking identifier",
    )

    @field_validator("dbms", "dbms_context", mode="before")
    @classmethod
    def normalize_dbms(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.strip().upper()
        return v

    @field_validator("query")
    @classmethod
    def validate_query_not_empty(cls, v: str) -> str:
        """Reject empty or whitespace-only queries."""
        if not v or not v.strip():
            raise ValueError("Query string cannot be empty or solely whitespace.")
        return v


class BatchDetectionRequest(BaseModel):
    """Batch SQL query detection request payload."""

    queries: list[Any] = Field(
        ...,
        min_length=1,
        max_length=100,
        description="List of SQL queries to evaluate (1 to 100 queries per batch)",
    )
    dbms: DBMSContextEnum | None = Field(
        default=None,
        description="Optional target DBMS dialect applicable to all batch items",
    )
    dbms_context: DBMSContextEnum | None = Field(
        default=None,
        description="Alias for dbms parameter",
    )
    batch_id: str | None = Field(
        default=None,
        description="Optional client-provided batch correlation identifier",
    )

    @field_validator("dbms", "dbms_context", mode="before")
    @classmethod
    def normalize_batch_dbms(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.strip().upper()
        return v

    @field_validator("queries", mode="before")
    @classmethod
    def normalize_batch_queries(cls, v: Any) -> Any:
        if isinstance(v, list):
            res = []
            for item in v:
                if isinstance(item, dict) and "query" in item:
                    res.append(item["query"])
                elif isinstance(item, str):
                    res.append(item)
                else:
                    # Preserve invalid types for per-item service validation.
                    res.append(item)
            return res
        return v


class BatchItemResult(BaseModel):
    """Individual item result within a batch response."""

    index: int = Field(..., description="0-indexed position corresponding to input list order")
    status: str = Field(..., description="Item evaluation status: success or error")
    detection: DetectionResponse | None = Field(default=None, description="Detection verdict if successful")
    data: DetectionResponse | None = Field(default=None, description="Alias for detection")
    success: bool | None = Field(default=None, description="Alias for status == 'success'")
    error: str | None = Field(default=None, description="Error details if item failed validation")


class BatchDetectionResponse(BaseModel):
    """Batch detection response contract preserving input ordering."""

    batch_id: str = Field(..., description="Unique tracking identifier for this batch")
    total_queries: int = Field(..., description="Total queries submitted in batch")
    processed_count: int = Field(..., description="Total queries processed")
    successful_count: int = Field(..., description="Number of queries successfully evaluated")
    failed_count: int = Field(..., description="Number of queries that encountered errors")
    total_latency_ms: float = Field(..., description="Total batch evaluation latency in milliseconds")
    results: list[BatchItemResult] = Field(..., description="Ordered list of individual detection results")
