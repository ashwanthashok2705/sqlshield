"""Detection Log ORM Model."""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base

if TYPE_CHECKING:
    from backend.app.models.event import AttackEvent
    from backend.app.models.user import AdminUser


class DetectionLog(Base):
    """Log of inspected inputs, prediction signals, and mitigation decisions."""

    __tablename__ = "detection_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    request_id: Mapped[str | None] = mapped_column(
        String(64), index=True, nullable=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("admin_users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    input_hash: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False
    )  # SHA256 of normalized text
    input_type: Mapped[str] = mapped_column(
        String(32), default="http_parameter", nullable=False
    )
    input_length: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_sample_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    prediction: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # NORMAL / SQL_INJECTION
    ml_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    rule_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, index=True, nullable=False)
    decision: Mapped[str] = mapped_column(
        String(32), index=True, nullable=False
    )  # ALLOW, MONITOR, REVIEW, BLOCK
    matched_rules: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
    explanation_summary: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    client_ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )

    # Relationships
    user: Mapped[Optional["AdminUser"]] = relationship(
        "AdminUser", back_populates="detection_logs"
    )
    attack_event: Mapped[Optional["AttackEvent"]] = relationship(
        "AttackEvent", back_populates="detection_log", uselist=False
    )

    def __repr__(self) -> str:
        return f"<DetectionLog(id='{self.id}', decision='{self.decision}', risk={self.risk_score})>"
