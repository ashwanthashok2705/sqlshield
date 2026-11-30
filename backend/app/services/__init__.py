"""Backend Services Package."""

from backend.app.services.detection_service import (
    DetectionService,
    get_detection_service,
)

__all__ = ["DetectionService", "get_detection_service"]
