"""Security, cryptography, and authentication utilities."""

import hashlib
import hmac
import ipaddress
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from jose import JWTError, jwt

from backend.app.core.config import settings

# Initialize Argon2id password hasher with RFC 9106 recommended defaults
ph = PasswordHasher(
    time_cost=2,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against an Argon2id hashed password."""
    try:
        return ph.verify(hashed_password, plain_password)
    except (VerifyMismatchError, Exception):
        return False


def get_password_hash(password: str) -> str:
    """Generate an Argon2id hash for a plaintext password."""
    return ph.hash(password)


def create_access_token(
    subject: str | Any,
    role: str,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed JWT access token containing subject and role claims."""
    now = datetime.now(UTC)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode: dict[str, Any] = {
        "sub": str(subject),
        "role": role,
        "exp": expire,
        "iat": now,
        "type": "access",
    }

    return jwt.encode(
        to_encode,
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token.

    Raises:
        JWTError: If token is invalid or expired.
    """
    if type(token) is not str or not 1 <= len(token) <= 4096:
        raise JWTError("Invalid access token")
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            options={"require_exp": True, "require_iat": True, "require_sub": True},
        )
        if (
            payload.get("type") != "access"
            or type(payload.get("sub")) is not str
            or not 1 <= len(payload["sub"]) <= 36
            or type(payload.get("exp")) is not int
            or type(payload.get("iat")) is not int
            or not 0 <= payload["iat"] < payload["exp"]
            or payload["iat"] > datetime.now(UTC).timestamp() + 30
            or payload["iat"] < settings.AUTH_SESSION_NOT_BEFORE
        ):
            raise JWTError("Invalid access token")
    except (ValueError, TypeError, OverflowError) as error:
        raise JWTError("Invalid access token") from error
    return payload


def generate_refresh_token() -> str:
    """Generate a high-entropy cryptographically random refresh token."""
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    """Compute SHA-256 hash of a token for secure database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_query(query: str) -> str:
    """Compute SHA-256 fingerprint of a normalized SQL query."""
    return hashlib.sha256(query.strip().encode("utf-8")).hexdigest()


def normalize_ip(ip: str) -> str:
    """Normalize an IPv4 or IPv6 address for consistent HMAC hashing (SEC-P9-001).

    Handles leading/trailing whitespace, IPv4 standard representation, and IPv6
    canonical forms. Falls back to stripped lowercase if unparseable.
    """
    clean = ip.strip()
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError:
        return clean.lower()


def hash_ip(ip: str | None, secret: str | None = None) -> str | None:
    """Compute HMAC-SHA256 hash of an IP address using a dedicated secret key (SEC-P9-001).

    Provides cryptographic protection against offline IP enumeration attacks across the
    IPv4/IPv6 address spaces.

    Args:
        ip: Client IP address string (IPv4 or IPv6), or None.
        secret: Optional explicit secret key for testing or key rotation; defaults to settings.IP_HASH_SECRET.

    Returns:
        64-character hexadecimal HMAC-SHA256 digest, or None if ip is None/empty.

    Raises:
        RuntimeError: If IP_HASH_SECRET is missing or empty in production mode.
        ValueError: If secret key is missing or empty.
    """
    if not ip or not ip.strip():
        return None

    key = secret if secret is not None else settings.IP_HASH_SECRET
    if not key:
        if settings.ENVIRONMENT.lower() == "production":
            raise RuntimeError("IP_HASH_SECRET must be configured in production for privacy-preserving IP telemetry.")
        raise ValueError("Missing IP hashing secret key.")

    normalized = normalize_ip(ip)
    return hmac.new(
        key.encode("utf-8"),
        normalized.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
