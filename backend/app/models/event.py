"""Attack Event ORM Model."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base


class AttackEvent(Base):
    """Correlated security attack event linked to a suspicious detection."""

    __tablename__ = "attack_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    detection_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("detection_logs.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    category: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False
    )  # BOOLEAN, UNION, ERROR, TIME, STACKED, OBFUSCATION
    severity: Mapped[str] = mapped_column(
        String(32), index=True, nullable=False
    )  # LOW, MEDIUM, HIGH, CRITICAL
    status: Mapped[str] = mapped_column(
        String(32), default="DETECTED", nullable=False
    )  # DETECTED, BLOCKED, MITIGATED
    attack_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )

    # Relationships
    detection_log: Mapped["DetectionLog"] = relationship(
        "DetectionLog", back_populates="attack_event"
    )
    alerts: Mapped[list["SecurityAlert"]] = relationship(
        "SecurityAlert", back_populates="event", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<AttackEvent(id='{self.id}', category='{self.category}', severity='{self.severity}')>"
