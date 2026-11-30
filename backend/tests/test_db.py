"""Database Schema and Connection Integration Tests."""

from sqlalchemy import inspect

from backend.app.db.session import engine


def test_database_connection() -> None:
    """Verify engine connects to PostgreSQL and fetches schema."""
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    expected_tables = {
        "admin_users",
        "refresh_tokens",
        "detection_logs",
        "attack_events",
        "security_alerts",
        "security_policies",
        "model_registry",
        "audit_logs",
        "alembic_version",
    }
    assert expected_tables.issubset(set(tables)), f"Missing tables: {expected_tables - set(tables)}"


def test_admin_users_columns() -> None:
    """Verify admin_users columns and types."""
    inspector = inspect(engine)
    columns = {col["name"] for col in inspector.get_columns("admin_users")}
    expected_columns = {
        "id",
        "username",
        "email",
        "password_hash",
        "full_name",
        "role",
        "is_active",
        "created_at",
        "updated_at",
        "last_login_at",
    }
    assert expected_columns.issubset(columns)


def test_refresh_tokens_columns() -> None:
    """Verify refresh_tokens columns and foreign key constraints."""
    inspector = inspect(engine)
    columns = {col["name"] for col in inspector.get_columns("refresh_tokens")}
    expected_columns = {
        "id",
        "user_id",
        "token_hash",
        "expires_at",
        "is_revoked",
        "replaced_by",
        "created_at",
    }
    assert expected_columns.issubset(columns)

    fks = inspector.get_foreign_keys("refresh_tokens")
    assert any(fk["referred_table"] == "admin_users" for fk in fks)


def test_detection_logs_columns() -> None:
    """Verify detection_logs schema includes user_id and request_id."""
    inspector = inspect(engine)
    columns = {col["name"] for col in inspector.get_columns("detection_logs")}
    expected_columns = {
        "id",
        "request_id",
        "user_id",
        "input_hash",
        "input_type",
        "input_length",
        "raw_sample_redacted",
        "prediction",
        "ml_confidence",
        "rule_score",
        "risk_score",
        "decision",
        "model_version",
        "policy_version",
        "latency_ms",
        "created_at",
    }
    assert expected_columns.issubset(columns)
