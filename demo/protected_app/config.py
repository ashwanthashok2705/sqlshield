"""Demo-only settings. Never read SQLShield's database/JWT configuration."""

import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, model_validator

DATA_ROOT = Path(__file__).resolve().parent / "data"


class DemoConfigurationError(RuntimeError):
    """Sanitized startup failure; never include settings values."""


class DemoSettings(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True, frozen=True)
    environment: str = "demo"
    api_url: str = "http://127.0.0.1:8001/api/v1"
    service_key: SecretStr = Field(repr=False)
    database: str = ":memory:"
    connect_timeout: float = Field(default=1.0, gt=0, le=10)
    total_timeout: float = Field(default=3.0, gt=0, le=30)
    max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)
    host: str = "127.0.0.1"
    port: int = Field(default=8011, ge=1024, le=65535)

    @model_validator(mode="after")
    def secure_demo(self):
        key = self.service_key.get_secret_value()
        parsed = urlsplit(self.api_url)
        try:
            port = parsed.port
        except ValueError:
            raise DemoConfigurationError("Invalid protected-demo configuration.") from None
        if (
            self.environment not in {"demo", "development", "testing"}
            or self.host not in {"127.0.0.1", "localhost"}
            or len(self.api_url) > 2048
            or any(char.isspace() for char in self.api_url)
            or "?" in self.api_url
            or "#" in self.api_url
            or re.fullmatch(r"[A-Za-z0-9_-]{43,128}", key) is None
            or len(set(key)) < 8
            or any(word in key.lower() for word in ("change-me", "changeme", "replace-me", "your-secret"))
            or parsed.scheme not in {"https", "http"}
            or (port is not None and not 1 <= port <= 65535)
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or (parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"})
            or not re.fullmatch(r"/[A-Za-z0-9_/-]*", parsed.path)
            or self.connect_timeout > self.total_timeout
        ):
            raise DemoConfigurationError("Invalid protected-demo configuration.")
        if self.database != ":memory:":
            path = Path(self.database)
            if not path.is_absolute():
                path = DATA_ROOT / path
            path = path.resolve()
            if not path.is_relative_to(DATA_ROOT.resolve()) or path.suffix != ".sqlite3":
                raise DemoConfigurationError(
                    "Demo database must be a dedicated SQLite file inside the demo data directory."
                )
        return self

    @property
    def database_path(self) -> str:
        if self.database == ":memory:":
            return self.database
        path = Path(self.database)
        return str((path if path.is_absolute() else DATA_ROOT / path).resolve())

    @classmethod
    def from_environment(cls):
        names = {
            "environment": "DEMO_ENVIRONMENT",
            "api_url": "DEMO_DETECTOR_API_URL",
            "service_key": "DEMO_SERVICE_KEY",
            "database": "DEMO_DATABASE",
            "connect_timeout": "DEMO_CONNECT_TIMEOUT",
            "total_timeout": "DEMO_TOTAL_TIMEOUT",
            "max_response_bytes": "DEMO_MAX_RESPONSE_BYTES",
            "host": "DEMO_HOST",
            "port": "DEMO_PORT",
        }
        try:
            return cls(**{field: os.environ[name] for field, name in names.items() if name in os.environ})
        except (ValidationError, ValueError, DemoConfigurationError):
            raise DemoConfigurationError("Protected demo requires valid explicit server-side configuration.") from None
