"""Detection History Pydantic Schemas."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DetectionHistoryItem(BaseModel):
    """Summarized detection log record for list views."""

    id: uuid.UUID
    request_id: str | None = None
    user_id: uuid.UUID | None = None
    input_hash: str
    input_type: str
    input_length: int
    prediction: str
    ml_confidence: float
    rule_score: float
    anomaly_score: float | None = None
    risk_score: float
    decision: str
    matched_rules: dict[str, Any] | None = None
    model_version: str
    policy_version: str
    latency_ms: float
    created_at: datetime

    model_config = ConfigDict(from_attributes=True, protected_namespaces=())


class DetectionHistoryDetail(DetectionHistoryItem):
    """Detailed detection log record."""

    raw_sample_redacted: str
    explanation_summary: dict[str, Any] | None = None
    client_ip_hash: str | None = None

    model_config = ConfigDict(from_attributes=True)


class DetectionHistoryListResponse(BaseModel):
    """Paginated collection of detection logs."""

    items: list[DetectionHistoryItem]
    total: int
    page: int
    size: int
    pages: int
