"""Security Policy ORM Model."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class SecurityPolicy(Base):
    """Dynamic configuration for hybrid detection weights, thresholds, and actions."""

    __tablename__ = "security_policies"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule_weight: Mapped[float] = mapped_column(Float, default=0.50, nullable=False)
    ml_weight: Mapped[float] = mapped_column(Float, default=0.40, nullable=False)
    anomaly_weight: Mapped[float] = mapped_column(Float, default=0.10, nullable=False)
    monitor_threshold: Mapped[float] = mapped_column(
        Float, default=25.0, nullable=False
    )
    review_threshold: Mapped[float] = mapped_column(
        Float, default=55.0, nullable=False
    )
    block_threshold: Mapped[float] = mapped_column(
        Float, default=80.0, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, index=True, nullable=False
    )
    version: Mapped[str] = mapped_column(String(32), default="v1.0", nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("admin_users.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<SecurityPolicy(name='{self.name}', active={self.is_active})>"
