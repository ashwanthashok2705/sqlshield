"""Security Alert ORM Model."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base


class SecurityAlert(Base):
    """Actionable alert generated for SOC analysts upon high-risk attacks."""

    __tablename__ = "security_alerts"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("attack_events.id", ondelete="CASCADE"),
        nullable=False,
    )
    alert_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # e.g., CRITICAL_SQLI_BLOCKED, MULTI_STAGE_ATTACK
    severity: Mapped[str] = mapped_column(
        String(32), index=True, nullable=False
    )  # LOW, MEDIUM, HIGH, CRITICAL
    message_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    is_resolved: Mapped[bool] = mapped_column(
        Boolean, default=False, index=True, nullable=False
    )
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("admin_users.id", ondelete="SET NULL"),
        nullable=True,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    resolution_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )

    # Relationships
    event: Mapped["AttackEvent"] = relationship(
        "AttackEvent", back_populates="alerts"
    )

    def __repr__(self) -> str:
        return f"<SecurityAlert(id='{self.id}', type='{self.alert_type}', resolved={self.is_resolved})>"
