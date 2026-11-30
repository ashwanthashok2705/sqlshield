"""Final correction regressions: guarded ASGI apps and mock sessions only."""

import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock

import pytest

from backend.security_tests.test_phase11_5_contract import hybrid_result


@pytest.mark.parametrize(
    "fields,expected",
    [
        ({"dbms": "mysql"}, "MYSQL"),
        ({"dbms_context": "postgresql"}, "POSTGRESQL"),
        ({"dbms": "mysql", "dbms_context": "postgresql"}, "MYSQL"),
    ],
)
def test_batch_dialect_matches_single_precedence(
    fields,
    expected,
    client_factory,
    security_modules,
    authenticate,
    detection_results,
    service_stub,
):
    with client_factory(security_modules.detect.router) as client:
        response = client.post("/api/v1/detect/batch", json={"queries": ["SELECT 1"], **fields}, headers=authenticate())
    assert response.status_code == 200
    assert service_stub.detect_batch.call_args.kwargs["dbms_context"].value == expected


@pytest.mark.parametrize("invalid", [None, 123, True, [], {}, {"query": None}])
def test_invalid_batch_types_are_not_successful_detections(security_modules, invalid):
    from backend.app.schemas.detection import BatchDetectionRequest

    payload = BatchDetectionRequest(queries=[invalid, "SELECT 1", {"query": "SELECT 2"}])
    service = security_modules.service.DetectionService()
    service._is_initialized = True
    service.hybrid_engine = Mock()
    service.hybrid_engine.analyze_batch.return_value = [
        hybrid_result("SELECT 1", "ALLOW", "available"),
        hybrid_result("SELECT 2", "ALLOW", "available"),
    ]
    for item in service.hybrid_engine.analyze_batch.return_value:
        item.input_id = None
    result = service.detect_batch(payload.queries)
    assert [item.status for item in result.results] == ["error", "success", "success"]
    assert result.successful_count == 2 and result.failed_count == 1
    assert service.hybrid_engine.analyze_batch.call_args.kwargs["inputs"] == ["SELECT 1", "SELECT 2"]


@pytest.mark.parametrize("health", ["available", "error", "unavailable"])
def test_component_failure_details_never_escape_mapper(security_modules, health):
    marker = "SYNTHETIC_SECRET_DSN_PASSWORD_TOKEN"
    result = hybrid_result("SELECT 1", "REVIEW", health)
    result.ml_result.error_message = marker
    result.rule_result.error_message = marker
    result.anomaly_result.error_message = marker
    result.warnings = [marker]
    mapped = security_modules.service.DetectionService()._map_hybrid_result_to_detection_response(result, "test")
    assert marker not in mapped.model_dump_json()
    assert mapped.ml_result.error_message == "ML analysis unavailable."
    assert mapped.warnings
    assert mapped.decision.value == "REVIEW"
    assert mapped.hybrid_risk_score == result.hybrid_risk_score


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("store_raw", [False, True])
def test_raw_evidence_storage_respects_policy(security_modules, monkeypatch, batch, store_raw):
    from backend.app.core.config import settings
    from backend.app.repositories.history_repo import HistoryRepository

    monkeypatch.setattr(settings, "STORE_RAW_PAYLOADS", store_raw)
    marker = "SYNTHETIC_PRIVATE_SQL"
    evidence = {"evidence_snippets": [marker], "matched_spans": [{"text": marker}], "has_override": False}
    record = dict(
        query_text=marker,
        prediction="NORMAL",
        ml_confidence=1,
        rule_score=0,
        risk_score=0,
        decision="ALLOW",
        model_version="fixture",
        policy_version="fixture",
        latency_ms=0,
        explanation_summary=evidence,
    )
    session = Mock(commit=AsyncMock(), refresh=AsyncMock())
    if batch:
        entries = asyncio.run(HistoryRepository.persist_batch(session, [record]))
        entry = entries[0]
    else:
        entry = asyncio.run(HistoryRepository.persist_detection(session, **record))
    assert (marker in str(entry.explanation_summary)) is store_raw
    assert (marker in entry.raw_sample_redacted) is store_raw
    assert entry.explanation_summary["has_override"] is False
    assert evidence["evidence_snippets"] == [marker]  # Caller/API evidence is intact.
    session.commit.assert_awaited_once()


@pytest.mark.parametrize("operation", ["create", "profile", "role", "status"])
@pytest.mark.parametrize("audit_fails", [False, True])
def test_user_change_and_audit_share_one_commit(
    operation,
    audit_fails,
    app_factory,
    security_modules,
    authenticate,
    repositories,
    db_session,
    user_factory,
):
    from fastapi.testclient import TestClient

    from backend.app.api.v1.users import router

    target = user_factory()
    target.email = "target@example.com"
    target.created_at = target.updated_at = datetime.now(UTC)
    for name in ("get_by_username", "get_by_email"):
        getattr(repositories.user, name).side_effect = None
        getattr(repositories.user, name).return_value = None
    for name in ("get_by_id", "create", "update", "revoke_all_user_tokens"):
        getattr(repositories.user, name).side_effect = None
        getattr(repositories.user, name).return_value = target
    repositories.audit.record_event.side_effect = RuntimeError("SYNTHETIC_PRIVATE_ERROR") if audit_fails else None
    db_session.commit.side_effect = None
    paths = {
        "create": (
            "post",
            "/api/v1/users",
            {"username": "new-user", "email": "new@example.com", "password": "SyntheticOnly123!"},
        ),
        "profile": ("patch", f"/api/v1/users/{target.id}", {"full_name": "Updated"}),
        "role": ("patch", f"/api/v1/users/{target.id}/roles", {"role": "viewer"}),
        "status": ("patch", f"/api/v1/users/{target.id}/status", {"is_active": False}),
    }
    method, path, payload = paths[operation]
    with TestClient(app_factory(router), raise_server_exceptions=False) as client:
        response = getattr(client, method)(path, json=payload, headers=authenticate("admin"))
    assert response.status_code == (500 if audit_fails else 201 if operation == "create" else 200)
    mutation = repositories.user.create if operation == "create" else repositories.user.update
    assert mutation.call_args.kwargs["commit"] is False
    assert repositories.audit.record_event.call_args.kwargs["commit"] is False
    if operation == "status":
        assert repositories.user.revoke_all_user_tokens.call_args.kwargs["commit"] is False
    if audit_fails:
        db_session.commit.assert_not_awaited()
        assert "SYNTHETIC_PRIVATE_ERROR" not in response.text
    else:
        db_session.commit.assert_awaited_once()


def test_session_dependency_rolls_back_failures(security_modules, db_session, monkeypatch):
    monkeypatch.setattr(security_modules.db, "AsyncSessionLocal", lambda: db_session)

    async def run():
        dependency = security_modules.db.get_async_db()
        assert await anext(dependency) is db_session
        with pytest.raises(RuntimeError):
            await dependency.athrow(RuntimeError("synthetic failure"))

    asyncio.run(run())
    db_session.rollback.assert_awaited_once()
    db_session.close.assert_awaited_once()


@pytest.mark.parametrize("audit_fails", [False, True])
def test_history_deletion_and_audit_share_one_commit(
    audit_fails,
    app_factory,
    authenticate,
    repositories,
    db_session,
):
    from uuid import uuid4

    from fastapi.testclient import TestClient

    from backend.app.api.v1.history import router

    repositories.history.delete_by_id.side_effect = None
    repositories.history.delete_by_id.return_value = True
    repositories.audit.record_event.side_effect = RuntimeError("synthetic failure") if audit_fails else None
    db_session.commit.side_effect = None
    with TestClient(app_factory(router), raise_server_exceptions=False) as client:
        response = client.delete(f"/api/v1/history/{uuid4()}", headers=authenticate("admin"))
    assert response.status_code == (500 if audit_fails else 200)
    assert repositories.history.delete_by_id.call_args.kwargs["commit"] is False
    assert repositories.audit.record_event.call_args.kwargs["commit"] is False
    assert db_session.commit.await_count == int(not audit_fails)


@pytest.mark.parametrize("commit", [False, True])
def test_repository_update_and_revocation_can_defer_commit(security_modules, user_factory, commit):
    from backend.app.repositories.user_repo import UserRepository

    session = Mock(commit=AsyncMock(), refresh=AsyncMock(), flush=AsyncMock(), execute=AsyncMock())
    user = user_factory()
    original_hash = user.password_hash
    asyncio.run(UserRepository.update(session, user, {"full_name": "Updated", "password": None}, commit=commit))
    assert user.full_name == "Updated" and user.password_hash == original_hash
    assert session.commit.await_count == int(commit)
    assert session.refresh.await_count == int(commit)
    assert session.flush.await_count == int(not commit)
    session.commit.reset_mock()
    asyncio.run(UserRepository.revoke_all_user_tokens(session, user.id, commit=commit))
    session.execute.assert_awaited_once()
    assert session.commit.await_count == int(commit)


@pytest.mark.parametrize("count", [0, 2])
def test_batch_engine_cannot_silently_drop_or_add_results(security_modules, count):
    service = security_modules.service.DetectionService()
    service._is_initialized = True
    service.hybrid_engine = Mock()
    service.hybrid_engine.analyze_batch.return_value = [object()] * count
    with pytest.raises(RuntimeError, match="Batch engine result count mismatch"):
        service.detect_batch(["SELECT 1"])


def test_health_does_not_claim_unchecked_migration_head(client_factory, security_modules, monkeypatch, service_stub):
    from backend.app.api.v1 import health
    from backend.app.schemas.health import ReadinessResponse

    monkeypatch.setattr(health, "check_database_connectivity", AsyncMock(return_value=True))
    service_stub.get_readiness.return_value = ReadinessResponse(
        status="ready", ready=True, timestamp=datetime.now(UTC), components={}
    )
    with client_factory(health.router) as client:
        response = client.get("/api/v1/ready")
    assert response.status_code == 200
    assert response.json()["components"]["postgresql"]["details"] == "PostgreSQL connection operational"
