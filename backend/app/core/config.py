"""SQLShield Application Configuration."""

import json
import os
import re
import time
from urllib.parse import quote

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

from backend.app.core.secret_policy import ConfigurationError, require_secret


class Settings(BaseSettings):
    """Application configuration settings loaded from environment variables."""

    # Application details
    ENVIRONMENT: str = "development"
    PROJECT_NAME: str = "SQLShield – SQL Injection Detection and Prevention Platform"
    API_V1_PREFIX: str = "/api/v1"
    DEBUG: bool = True

    @field_validator("ENVIRONMENT", mode="before")
    @classmethod
    def normalize_environment(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value

    # Server binding
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8001
    ANALYSIS_CAPACITY: int = Field(default=4, ge=1, le=32)
    ANALYSIS_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=60, allow_inf_nan=False)

    # CORS configuration
    CORS_ORIGINS: list[str] | str = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
    ]

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: str | list[str]) -> list[str]:
        """Parse CORS origins if passed as JSON string or comma-separated list."""
        if isinstance(v, str):
            if v.startswith("[") and v.endswith("]"):
                try:
                    return json.loads(v)
                except Exception:
                    pass
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, list):
            return v
        return ["http://localhost:5173", "http://localhost:3000"]

    # Security & Authentication
    SECRET_KEY: str = Field(default="", repr=False)
    IP_HASH_SECRET: str = Field(default="", repr=False)
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    # Persist this incident boundary through image rollback. Zero preserves legacy policy.
    AUTH_SESSION_NOT_BEFORE: int = Field(default=0, ge=0, le=253402300799)

    @field_validator("AUTH_SESSION_NOT_BEFORE", mode="before")
    @classmethod
    def validate_session_cutoff(cls, value: object) -> int:
        if type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,11}", value):
            value = int(value)
        if type(value) is not int or not 0 <= value <= int(time.time()) + 30:
            raise ConfigurationError("AUTH_SESSION_NOT_BEFORE requires a nonnegative UTC epoch without future drift.")
        return value

    ALLOW_ANONYMOUS_DETECTION: bool = False
    DETECTION_SERVICE_KEYS: list[SecretStr] = Field(default_factory=list, repr=False)
    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_EMAIL: str = "admin@sqlshield.io"
    DEFAULT_ADMIN_PASSWORD: str = Field(default="", repr=False)

    # None preserves local bootstrap; production requires explicit True.
    BOOTSTRAP_ADMIN: bool | None = None

    @property
    def bootstrap_admin_enabled(self) -> bool:
        return self.BOOTSTRAP_ADMIN is True or (
            self.BOOTSTRAP_ADMIN is None and self.ENVIRONMENT.lower() != "production"
        )

    # PostgreSQL Database Credentials
    POSTGRES_SERVER: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "sqlshield"
    POSTGRES_PASSWORD: str = Field(default="", repr=False)
    POSTGRES_DB: str = "sqlshield_db"
    DATABASE_URL: str | None = Field(default=None, repr=False)
    ASYNC_DATABASE_URL: str | None = Field(default=None, repr=False)

    @property
    def sync_database_url(self) -> str:
        """Return the effective synchronous SQLAlchemy connection string."""
        if self.DATABASE_URL:
            # If standard postgresql:// prefix is given, psycopg2 handles it directly
            if self.DATABASE_URL.startswith("postgresql+asyncpg://"):
                return self.DATABASE_URL.replace("postgresql+asyncpg://", "postgresql://", 1)
            return self.DATABASE_URL
        return (
            f"postgresql://{quote(self.POSTGRES_USER, safe='')}:{quote(self.POSTGRES_PASSWORD, safe='')}@"
            f"{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    @property
    def async_database_url(self) -> str:
        """Return the effective asynchronous SQLAlchemy connection string using asyncpg."""
        if self.ASYNC_DATABASE_URL:
            return self.ASYNC_DATABASE_URL
        if self.DATABASE_URL:
            if self.DATABASE_URL.startswith("postgresql://"):
                return self.DATABASE_URL.replace("postgresql://", "postgresql+asyncpg://", 1)
            return self.DATABASE_URL
        return (
            f"postgresql+asyncpg://{quote(self.POSTGRES_USER, safe='')}:{quote(self.POSTGRES_PASSWORD, safe='')}@"
            f"{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    # Privacy & Sensitive Payload Storage Policy
    STORE_RAW_PAYLOADS: bool = False
    PAYLOAD_HASH_ALGORITHM: str = "sha256"

    # Detection & Risk Policies
    MAX_INPUT_LENGTH: int = 8192
    MAX_BATCH_SIZE: int = 100
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 120

    # Risk Weights (Phase 6 Fusion Baseline: 70% ML, 30% Rules, Anomaly in Observation Mode)
    DEFAULT_ML_WEIGHT: float = 0.70
    DEFAULT_RULE_WEIGHT: float = 0.30
    DEFAULT_ANOMALY_WEIGHT: float = 0.00

    # Risk Thresholds (0.0 to 100.0)
    # 0.0 - 19.9: ALLOW, 20.0 - 39.9: MONITOR, 40.0 - 69.9: REVIEW, 70.0 - 100.0: BLOCK
    THRESHOLD_MONITOR: float = 20.0
    THRESHOLD_REVIEW: float = 40.0
    THRESHOLD_BLOCK: float = 70.0

    # Policy & Model Versioning
    POLICY_VERSION: str = "1.0.0"
    MODEL_VERSION: str = "EXP-06-SVM-C1.0"

    # Artifact Storage Paths
    MODEL_ARTIFACT_PATH: str = "ml/artifacts/models/champion_model.joblib"
    PIPELINE_ARTIFACT_PATH: str = "ml/artifacts/preprocessing/fitted_pipeline.joblib"
    ANOMALY_MODEL_ARTIFACT_PATH: str = "ml/artifacts/anomaly/isolation_forest_model.joblib"
    SHAP_BACKGROUND_DATA_PATH: str = "ml/artifacts/explainability/background_sample.npz"

    @model_validator(mode="after")
    def validate_detection_access(self) -> "Settings":
        if self.ALLOW_ANONYMOUS_DETECTION and self.ENVIRONMENT not in {"development", "demo", "testing"}:
            raise ConfigurationError("Anonymous detection is permitted only in development, demo or testing.")
        if len(self.DETECTION_SERVICE_KEYS) > 2:
            raise ConfigurationError("DETECTION_SERVICE_KEYS permits at most two keys during rotation.")
        values = [key.get_secret_value() for key in self.DETECTION_SERVICE_KEYS]
        for value in values:
            require_secret("DETECTION_SERVICE_KEYS", value, explicit=True, minimum=43)
            if re.fullmatch(r"[A-Za-z0-9_-]{43,128}", value) is None:
                raise ConfigurationError("DETECTION_SERVICE_KEYS requires bounded URL-safe random keys.")
            if value in {self.SECRET_KEY, self.IP_HASH_SECRET, self.POSTGRES_PASSWORD, self.DEFAULT_ADMIN_PASSWORD}:
                raise ConfigurationError("Detection service keys must be independent of other secrets.")
        if len(set(values)) != len(values):
            raise ConfigurationError("DETECTION_SERVICE_KEYS must contain distinct keys.")
        return self

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if self.ALGORITHM not in {"HS256", "HS384", "HS512"}:
            raise ConfigurationError("JWT signing requires an approved HMAC algorithm.")
        if self.ENVIRONMENT.lower() != "production":
            return self
        if self.DEBUG and "DEBUG" in self.model_fields_set:
            raise ConfigurationError("Production DEBUG must be disabled.")
        self.DEBUG = False
        if any(origin in {"*", "null"} for origin in self.CORS_ORIGINS):
            raise ConfigurationError("Production CORS requires explicit origins.")
        for name in ("SECRET_KEY", "IP_HASH_SECRET"):
            require_secret(name, getattr(self, name), explicit=name in self.model_fields_set, minimum=32)
        if self.SECRET_KEY == self.IP_HASH_SECRET:
            raise ConfigurationError("JWT and IP hashing secrets must be distinct.")
        # Validate both effective connections, including independently supplied URLs.
        for name, url in (("DATABASE_URL", self.sync_database_url), ("ASYNC_DATABASE_URL", self.async_database_url)):
            try:
                parsed = make_url(url)
                password = parsed.password
                valid_connection = parsed.drivername.startswith("postgresql") and bool(
                    parsed.username and parsed.host and parsed.database
                )
            except Exception:
                raise ConfigurationError(f"{name} must be a valid PostgreSQL connection URL.") from None
            if not valid_connection:
                raise ConfigurationError(f"{name} must be a valid PostgreSQL connection URL.")
            explicit = (
                name in self.model_fields_set
                or "DATABASE_URL" in self.model_fields_set
                or "POSTGRES_PASSWORD" in self.model_fields_set
            )
            require_secret(name, password, explicit=explicit, minimum=16)
        if self.bootstrap_admin_enabled:
            require_secret(
                "DEFAULT_ADMIN_PASSWORD",
                self.DEFAULT_ADMIN_PASSWORD,
                explicit="DEFAULT_ADMIN_PASSWORD" in self.model_fields_set,
                minimum=16,
            )
        return self

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
        hide_input_in_errors=True,
    )


settings = Settings(_env_file=None) if os.environ.get("SQLSHIELD_DISABLE_DOTENV") == "1" else Settings()
