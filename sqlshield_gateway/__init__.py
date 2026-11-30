"""SQLShield's reusable explicit operation gateway; no import-time I/O."""

from sqlshield_gateway.client import ClientLifecycleError, DetectionClient
from sqlshield_gateway.config import GatewayConfigurationError, GatewaySettings
from sqlshield_gateway.events import EnforcementEvent, ExecutionStatus, FailureCategory
from sqlshield_gateway.policy import Action, Verdict
from sqlshield_gateway.protection import (
    ContextRejected,
    EnforcementContext,
    OperationFailed,
    Protection,
    ProtectionDenied,
)
from sqlshield_gateway.schemas import DecisionEnum

__all__ = [
    "Action",
    "ClientLifecycleError",
    "ContextRejected",
    "DecisionEnum",
    "DetectionClient",
    "EnforcementContext",
    "EnforcementEvent",
    "ExecutionStatus",
    "FailureCategory",
    "GatewayConfigurationError",
    "GatewaySettings",
    "OperationFailed",
    "Protection",
    "ProtectionDenied",
    "Verdict",
]
