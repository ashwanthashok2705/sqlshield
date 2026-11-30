# Publication review: URI literals below are non-live validation fixtures; never deployment credentials.
"""Artifact-free admission-policy checks; no application imports or I/O."""

import pytest

from backend.testing.integration_policy import UnsafeTestConfiguration, integration_environment

URL = "postgresql://sqlshield_test:synthetic-only@127.0.0.1:55432/sqlshield_test_unit"


@pytest.mark.parametrize("environment", [{}, {"DATABASE_URL": URL}, {"SQLSHIELD_TEST_DATABASE_URL": URL}])
def test_no_implicit_opt_in(environment):
    with pytest.raises(UnsafeTestConfiguration):
        integration_environment(environment)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "postgresql://sqlshield_test:synthetic@prod.example:5432/sqlshield_test_unit",
        URL.replace("sqlshield_test_unit", "sqlshield_db"),
        URL.replace("sqlshield_test:", "postgres:"),
        URL + "?host=production",
        URL + "#fragment",
        URL.replace(":55432", ""),
        "not-a-url",
        URL.replace("synthetic-only@", "@"),
        URL.replace(":55432", ":invalid"),
    ],
)
def test_unsafe_targets_fail_closed(url):
    with pytest.raises(UnsafeTestConfiguration) as caught:
        integration_environment({"SQLSHIELD_RUN_DB_TESTS": "1", "SQLSHIELD_TEST_DATABASE_URL": url})
    assert "synthetic" not in str(caught.value)


def test_only_explicit_test_url_is_selected():
    result = integration_environment(
        {
            "SQLSHIELD_RUN_DB_TESTS": "1",
            "SQLSHIELD_TEST_DATABASE_URL": URL,
            "DATABASE_URL": "postgresql://production.invalid/live",
        }
    )
    assert result["DATABASE_URL"] == URL
    assert result["ASYNC_DATABASE_URL"].startswith("postgresql+asyncpg://")
    assert result["BOOTSTRAP_ADMIN"] == "false"
    assert result["ENVIRONMENT"] == "testing"
