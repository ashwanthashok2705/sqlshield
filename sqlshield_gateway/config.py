"""Explicit server-side configuration; no dotenv, environment or I/O on import."""

import re
from typing import Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator


class GatewayConfigurationError(ValueError):
    """A fixed diagnostic: no settings values or credentials."""


class GatewaySettings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)

    endpoint: str = Field(repr=False)
    service_key: SecretStr = Field(repr=False, exclude=True)
    transport_security: Literal["loopback_http", "verified_https"] = "loopback_http"
    connect_timeout: float = Field(default=1.0, gt=0, le=10, allow_inf_nan=False)
    response_timeout: float = Field(default=3.0, gt=0, le=30, allow_inf_nan=False)
    max_input_chars: int = Field(default=8192, ge=1, le=8192)
    max_input_bytes: int = Field(default=32768, ge=1, le=32768)
    max_request_bytes: int = Field(default=65536, ge=256, le=65536)
    max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)
    max_connections: int = Field(default=32, ge=1, le=128)
    max_keepalive_connections: int = Field(default=16, ge=0, le=128)
    authorization_ttl: float = Field(default=5.0, gt=0, le=30, allow_inf_nan=False)
    emit_events: bool = True
    max_inflight: int = Field(default=32, ge=1, le=128)
    max_protected_requests: int = Field(default=128, ge=1, le=1024)
    shutdown_timeout: float = Field(default=5.0, gt=0, le=30, allow_inf_nan=False)

    def __init__(self, **data: Any) -> None:
        try:
            super().__init__(**data)
        except (ValueError, TypeError):
            raise GatewayConfigurationError("Invalid explicit SQLShield gateway configuration.") from None

    @model_validator(mode="after")
    def secure_endpoint(self) -> Self:
        parsed = urlsplit(self.endpoint)
        key = self.service_key.get_secret_value()
        if (
            len(self.endpoint) > 2048
            or not self.endpoint.isascii()
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in self.endpoint)
            or parsed.username is not None
            or parsed.password is not None
            or "?" in self.endpoint
            or "#" in self.endpoint
            or "\\" in self.endpoint
            or not parsed.hostname
            or (parsed.port is not None and not 1 <= parsed.port <= 65535)
            or re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+", parsed.path) is None
            or (
                self.transport_security == "loopback_http"
                and (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"})
            )
            or (self.transport_security == "verified_https" and parsed.scheme != "https")
            or re.fullmatch(r"[A-Za-z0-9_-]{43,128}", key) is None
            or len(set(key)) < 8
            or any(s in key.lower() for s in ("change-me", "changeme", "replace-me", "your-secret"))
            or self.connect_timeout > self.response_timeout
            or self.max_keepalive_connections > self.max_connections
        ):
            raise ValueError("Unsafe gateway configuration")
        return self


def validated_settings(settings: GatewaySettings) -> GatewaySettings:
    """Revalidate even settings created through Pydantic's trusted bypass methods."""
    if type(settings) is not GatewaySettings or not set(settings.__dict__) <= set(GatewaySettings.model_fields):
        raise GatewayConfigurationError("GatewaySettings is required.")
    try:
        return GatewaySettings(**{name: getattr(settings, name) for name in GatewaySettings.model_fields})
    except (AttributeError, TypeError, ValueError):
        raise GatewayConfigurationError("Invalid explicit SQLShield gateway configuration.") from None
