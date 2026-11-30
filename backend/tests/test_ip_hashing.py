"""Unit and Integration Tests for Client IP Privacy and HMAC-SHA256 Hashing (SEC-P9-001)."""

import re
import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import Settings, settings
from backend.app.core.security import hash_ip, normalize_ip


def test_ip_hash_deterministic_correlation() -> None:
    """Verify that same IP and same secret key produce the exact same HMAC hash."""
    ip = "198.51.100.42"
    key = "super-secret-telemetry-key-2026"
    hash_1 = hash_ip(ip, secret=key)
    hash_2 = hash_ip(ip, secret=key)

    assert hash_1 is not None
    assert hash_1 == hash_2, "Same IP and same secret key must produce deterministic hashes"


def test_ip_hash_different_keys() -> None:
    """Verify that same IP with different secret keys produces distinct hashes."""
    ip = "198.51.100.42"
    key_a = "telemetry-secret-key-alpha-2026"
    key_b = "telemetry-secret-key-beta-2026"

    hash_a = hash_ip(ip, secret=key_a)
    hash_b = hash_ip(ip, secret=key_b)

    assert hash_a != hash_b, "Different keys must yield cryptographically distinct HMAC digests"


def test_ip_hash_different_ips() -> None:
    """Verify that different IPs with the same secret key produce distinct hashes."""
    key = "consistent-evaluation-key-2026"
    hash_1 = hash_ip("192.168.1.1", secret=key)
    hash_2 = hash_ip("192.168.1.2", secret=key)

    assert hash_1 != hash_2, "Distinct IP addresses must produce distinct hash outputs"


def test_ip_hash_length_and_hex_format() -> None:
    """Verify HMAC output matches the expected SHA-256 64-character hexadecimal format."""
    digest = hash_ip("10.100.200.5", secret="verification-key")
    assert digest is not None
    assert len(digest) == 64, "HMAC-SHA256 hex digest must be precisely 64 characters long"
    assert re.fullmatch(r"^[0-9a-f]{64}$", digest) is not None, "Digest must only contain valid lowercase hex characters"


def test_ip_normalization_ipv4_and_ipv6() -> None:
    """Verify IP normalization handles whitespace, IPv4 representations, and IPv6 canonical compression."""
    key = "normalization-test-key"

    # Whitespace normalization
    h_clean = hash_ip("192.0.2.1", secret=key)
    h_spaces = hash_ip("   192.0.2.1   \t\n", secret=key)
    assert h_clean == h_spaces, "Leading and trailing whitespace must be normalized before hashing"

    # IPv6 canonical form compression
    ipv6_expanded = "2001:0db8:0000:0000:0000:ff00:0042:8329"
    ipv6_compressed = "2001:db8::ff00:42:8329"
    assert normalize_ip(ipv6_expanded) == normalize_ip(ipv6_compressed)
    assert hash_ip(ipv6_expanded, secret=key) == hash_ip(ipv6_compressed, secret=key)

    # Empty and None handling
    assert hash_ip(None, secret=key) is None
    assert hash_ip("", secret=key) is None
    assert hash_ip("   ", secret=key) is None


def test_missing_production_configuration_fails_safely(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify that missing or insecure IP_HASH_SECRET fails safely in production mode."""
    # 1. Test runtime exception when secret is empty in production
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    with pytest.raises(RuntimeError, match="IP_HASH_SECRET must be configured in production"):
        hash_ip("10.0.0.1", secret="")

    # 2. Test Pydantic model validator failure when creating production settings with default secret
    with pytest.raises(ValueError, match="IP_HASH_SECRET must be explicitly set to a strong secret"):
        Settings(
            ENVIRONMENT="production",
            IP_HASH_SECRET="change-me-publication-test-marker",
            SECRET_KEY="a-very-long-production-jwt-secret-key-32-chars-min",
        )


def test_original_ip_never_persisted(client: TestClient) -> None:
    """Verify that original client IP is never persisted in detection history."""
    test_ip = "198.51.100.99"
    query = "SELECT secret_data FROM confidential_table WHERE id = 1"

    # Submit detection request
    resp = client.post(
        "/api/v1/detect",
        json={"query": query},
        headers={"X-Forwarded-For": test_ip},
    )
    assert resp.status_code == 200

    # Login as admin to inspect history records
    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    token = login_resp.json()["access_token"]

    history_resp = client.get(
        "/api/v1/history?size=10",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert history_resp.status_code == 200
    items = history_resp.json()["items"]

    # Verify that test_ip appears nowhere in stored telemetry
    for item in items:
        assert item.get("client_ip") != test_ip
        if item.get("client_ip_hash"):
            assert len(item["client_ip_hash"]) == 64
            assert item["client_ip_hash"] != test_ip
