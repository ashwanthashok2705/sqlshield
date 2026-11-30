"""Fail-closed, explicit local disposable-database admission policy."""

import re
from collections.abc import Mapping
from urllib.parse import urlsplit


class UnsafeTestConfiguration(RuntimeError):
    """Messages must never include connection strings or credentials."""


def integration_environment(environment: Mapping[str, str]) -> dict[str, str]:
    if environment.get("SQLSHIELD_RUN_DB_TESTS") != "1":
        raise UnsafeTestConfiguration("Database integration tests require explicit SQLSHIELD_RUN_DB_TESTS=1.")
    url = environment.get("SQLSHIELD_TEST_DATABASE_URL", "")
    try:
        parsed = urlsplit(url)
        valid = (
            parsed.scheme == "postgresql"
            and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            and parsed.username == "sqlshield_test"
            and bool(parsed.password)
            and parsed.port is not None
            and re.fullmatch(r"/sqlshield_test_[a-z0-9_]{1,40}", parsed.path) is not None
            and not parsed.query
            and not parsed.fragment
            and not any(char.isspace() for char in url)
        )
    except (ValueError, TypeError):
        valid = False
    if not valid:
        raise UnsafeTestConfiguration(
            "Provide an explicit loopback PostgreSQL URL with port, sqlshield_test role, password, "
            "and sqlshield_test_ database suffix; query options are forbidden. No application URL fallback is allowed."
        ) from None
    return {
        "ENVIRONMENT": "testing",
        "BOOTSTRAP_ADMIN": "false",
        "DATABASE_URL": url,
        "ASYNC_DATABASE_URL": url.replace("postgresql://", "postgresql+asyncpg://", 1),
        "ALLOW_ANONYMOUS_DETECTION": "true",
    }
