"""R2 authorization checks using real JWT/RBAC and mocked database/inference."""

from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest


@pytest.fixture
def explanation_result(security_modules, service_stub):
    from backend.app.schemas.explain import ExplainResponse

    result = ExplainResponse(
        query="SELECT 1",
        predicted_class=0,
        malicious_probability=0.1,
        decision_margin=0.0,
        base_value=0.0,
        additivity_delta=0.0,
        top_positive_features=[],
        top_negative_features=[],
        human_readable_explanation="Synthetic explanation",
        status="available",
        inference_time_ms=0.0,
    )
    service_stub.explain.side_effect = None
    service_stub.explain.return_value = result
    return result


@pytest.mark.parametrize("case", ["missing", "invalid", "expired", "basic", "empty-bearer", "inactive", "nonexistent"])
@pytest.mark.parametrize("available", [True, False])
def test_invalid_identity_never_reaches_explanation(
    case,
    available,
    client_factory,
    security_modules,
    authenticate,
    db_session,
    service_stub,
):
    from backend.app.core.security import create_access_token

    headers = {}
    if case == "invalid":
        headers = {"Authorization": "Bearer synthetic.invalid.token"}
    elif case == "basic":
        headers = {"Authorization": "Basic synthetic"}
    elif case == "empty-bearer":
        headers = {"Authorization": "Bearer"}
    elif case == "expired":
        token = create_access_token(uuid4(), "analyst", expires_delta=timedelta(minutes=-1))
        headers = {"Authorization": "Bearer " + token}
    elif case == "inactive":
        headers = authenticate("analyst", active=False)
    elif case == "nonexistent":
        headers = authenticate("analyst")
        db_session.execute.return_value = SimpleNamespace(scalar_one_or_none=lambda: None)
    service_stub.shap_explainer = SimpleNamespace(is_available=available)
    with client_factory(security_modules.explain.router) as client:
        response = client.post("/api/v1/explain", json={"query": "SELECT 1"}, headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    service_stub.explain.assert_not_called()
    if case not in {"inactive", "nonexistent"}:
        db_session.execute.assert_not_awaited()


@pytest.mark.parametrize(
    "role,status", [("admin", 200), ("analyst", 200), ("ml_engineer", 200), ("developer", 403), ("viewer", 403)]
)
def test_role_matrix(role, status, client_factory, security_modules, authenticate, service_stub, explanation_result):
    with client_factory(security_modules.explain.router) as client:
        response = client.post("/api/v1/explain", json={"query": "SELECT 1", "top_k": 3}, headers=authenticate(role))
    assert response.status_code == status
    if status == 200:
        assert response.json() == explanation_result.model_dump(mode="json")
        service_stub.explain.assert_called_once_with(query="SELECT 1", top_k=3)
    else:
        assert "explanation:view" in response.json()["detail"]
        service_stub.explain.assert_not_called()


@pytest.mark.parametrize("role", ["developer", "viewer"])
def test_permission_denial_precedes_component_status(
    role, client_factory, security_modules, authenticate, service_stub
):
    service_stub.shap_explainer = None
    with client_factory(security_modules.explain.router) as client:
        response = client.post("/api/v1/explain", json={"query": "SELECT 1"}, headers=authenticate(role))
    assert response.status_code == 403
    service_stub.explain.assert_not_called()


@pytest.mark.parametrize("role", ["admin", "analyst", "ml_engineer"])
@pytest.mark.parametrize(
    "payload", [{"query": ""}, {"query": "SELECT 1", "top_k": 0}, {"query": "SELECT 1", "top_k": 51}]
)
def test_authorized_validation_preserved(role, payload, client_factory, security_modules, authenticate, service_stub):
    with client_factory(security_modules.explain.router) as client:
        response = client.post("/api/v1/explain", json=payload, headers=authenticate(role))
    assert response.status_code == 422
    assert response.json()["error"] == "Validation Error"
    assert response.json()["detail"] == response.json()["details"]
    service_stub.explain.assert_not_called()


@pytest.mark.parametrize("role", ["admin", "analyst", "ml_engineer"])
@pytest.mark.parametrize("component", [None, SimpleNamespace(is_available=False)])
def test_authorized_component_unavailable(
    role, component, client_factory, security_modules, authenticate, service_stub
):
    service_stub.shap_explainer = component
    with client_factory(security_modules.explain.router) as client:
        response = client.post("/api/v1/explain", json={"query": "SELECT 1"}, headers=authenticate(role))
    assert response.status_code == 503
    service_stub.explain.assert_not_called()


def test_shared_inactive_user_behavior_unchanged(app_factory, security_modules, authenticate, service_stub):
    from fastapi import Depends
    from fastapi.testclient import TestClient

    app = app_factory()

    @app.get("/shared-auth-probe")
    async def probe(user=Depends(security_modules.auth.get_current_user)):
        return {"role": user.role}

    with TestClient(app) as client:
        assert client.get("/shared-auth-probe", headers=authenticate(active=False)).status_code == 403
    service_stub.explain.assert_not_called()
