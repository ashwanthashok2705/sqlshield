"""R3: presented credentials never downgrade to anonymous detection."""

from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

pytestmark = pytest.mark.usefixtures("anonymous_detection")


def assert_no_detection(service_stub, repositories, db_session):
    service_stub.detect.assert_not_called()
    service_stub.detect_batch.assert_not_called()
    repositories.history.persist_detection.assert_not_awaited()
    repositories.history.persist_batch.assert_not_awaited()
    db_session.__aenter__.assert_not_awaited()


@pytest.mark.parametrize("role", [None, "admin", "analyst", "ml_engineer", "developer", "viewer"])
def test_anonymous_and_role_behavior(
    role,
    detection_route,
    detection_results,
    client_factory,
    security_modules,
    user_factory,
    db_session,
    service_stub,
    repositories,
):
    from backend.app.core.rbac import Permission, has_permission
    from backend.app.core.security import create_access_token

    path, payload, method = detection_route
    headers = {}
    user = None
    if role is not None:
        user = user_factory(role)
        db_session.execute.side_effect = None
        db_session.execute.return_value = SimpleNamespace(scalar_one_or_none=lambda: user)
        headers = {"Authorization": "Bearer " + create_access_token(user.id, role)}
    permitted = role is None or has_permission(role, Permission.DETECTION_SUBMIT)
    with client_factory(security_modules.detect.router) as client:
        response = client.post(path, json=payload, headers=headers)
    assert response.status_code == (200 if permitted else 403)
    if not permitted:
        assert "detection:submit" in response.json()["detail"]
        assert_no_detection(service_stub, repositories, db_session)
        return
    assert response.json() == detection_results[method].model_dump(mode="json")
    getattr(service_stub, method).assert_called_once()
    call = getattr(service_stub, method).call_args.kwargs
    assert call["query" if method == "detect" else "queries"] == payload.get("query", payload.get("queries"))
    if method == "detect":
        repositories.history.persist_detection.assert_awaited_once()
        record = repositories.history.persist_detection.call_args.kwargs
        assert record["query_text"] == "SELECT 1"
        repositories.history.persist_batch.assert_not_awaited()
    else:
        repositories.history.persist_batch.assert_awaited_once()
        record = repositories.history.persist_batch.call_args.args[1][0]
        assert record["query_text"] == "SELECT 1"
        repositories.history.persist_detection.assert_not_awaited()
    assert record["user_id"] == (user.id if user else None)
    if role is None:
        db_session.execute.assert_not_awaited()
    else:
        db_session.execute.assert_awaited_once()


@pytest.mark.parametrize("ready", [True, False])
@pytest.mark.parametrize(
    "case",
    [
        "expired",
        "invalid-signature",
        "malformed-jwt",
        "missing-subject",
        "invalid-uuid",
        "non-string-subject",
        "nonexistent",
        "inactive",
        "basic",
        "empty-header",
        "empty-bearer",
        "bare-bearer",
        "malformed-header",
        "tab-separator",
        "extra-space",
        "combined",
        "duplicate-valid",
        "duplicate-invalid-first",
        "duplicate-valid-first",
        "refresh-token",
    ],
)
def test_rejected_credentials_never_execute_or_persist(
    case,
    ready,
    detection_route,
    client_factory,
    security_modules,
    authenticate,
    db_session,
    service_stub,
    repositories,
):
    from jose import jwt

    from backend.app.core.config import settings
    from backend.app.core.security import create_access_token

    headers = authenticate("analyst")
    valid = headers["Authorization"]
    if case == "expired":
        headers = {"Authorization": "Bearer " + create_access_token(uuid4(), "analyst", timedelta(minutes=-1))}
    elif case in {"invalid-signature", "missing-subject", "invalid-uuid", "non-string-subject", "refresh-token"}:
        claims = {"sub": str(uuid4()), "type": "access"}
        key = settings.SECRET_KEY
        if case == "invalid-signature":
            key = "synthetic-unrelated-signing-key-for-r3-only"
        elif case == "missing-subject":
            del claims["sub"]
        elif case == "invalid-uuid":
            claims["sub"] = "synthetic-invalid-uuid"
        elif case == "non-string-subject":
            claims["sub"] = ["synthetic"]
        else:
            claims["type"] = "refresh"
        headers = {"Authorization": "Bearer " + jwt.encode(claims, key, algorithm=settings.ALGORITHM)}
    elif case == "nonexistent":
        db_session.execute.return_value = SimpleNamespace(scalar_one_or_none=lambda: None)
    elif case == "inactive":
        headers = authenticate("analyst", active=False)
    elif case.startswith("duplicate"):
        values = {
            "duplicate-valid": [valid, valid],
            "duplicate-invalid-first": ["Bearer synthetic.invalid", valid],
            "duplicate-valid-first": [valid, "Bearer synthetic.invalid"],
        }[case]
        headers = [("Authorization", values[0]), ("authorization", values[1])]
    else:
        value = {
            "malformed-jwt": "Bearer synthetic.invalid.token",
            "basic": "Basic synthetic",
            "empty-header": "",
            "empty-bearer": "Bearer ",
            "bare-bearer": "Bearer",
            "malformed-header": valid + " extra",
            "tab-separator": valid.replace(" ", "\t", 1),
            "extra-space": valid.replace(" ", "  ", 1),
            "combined": valid + ", " + valid,
        }[case]
        headers = {"Authorization": value}
    service_stub.is_ready = ready
    path, payload, _ = detection_route
    with client_factory(security_modules.detect.router) as client:
        response = client.post(path, json=payload, headers=headers)
    assert response.status_code == 401
    assert response.json()["detail"] == "Could not validate credentials"
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert_no_detection(service_stub, repositories, db_session)
    if case in {"nonexistent", "inactive"}:
        db_session.execute.assert_awaited_once()
    else:
        db_session.execute.assert_not_awaited()


def test_bearer_scheme_is_case_insensitive(
    detection_route,
    detection_results,
    client_factory,
    security_modules,
    authenticate,
):
    headers = authenticate("analyst")
    headers["Authorization"] = headers["Authorization"].replace("Bearer", "bEaReR", 1)
    path, payload, _ = detection_route
    with client_factory(security_modules.detect.router) as client:
        assert client.post(path, json=payload, headers=headers).status_code == 200


@pytest.mark.parametrize("authenticated", [False, True])
def test_permitted_validation_is_preserved(
    authenticated,
    detection_route,
    client_factory,
    security_modules,
    authenticate,
    service_stub,
    repositories,
    db_session,
):
    path, _, method = detection_route
    payload = {"query": ""} if method == "detect" else {"queries": []}
    headers = authenticate("analyst") if authenticated else {}
    with client_factory(security_modules.detect.router) as client:
        response = client.post(path, json=payload, headers=headers)
    assert response.status_code == 422
    assert response.json()["error"] == "Validation Error"
    assert_no_detection(service_stub, repositories, db_session)
