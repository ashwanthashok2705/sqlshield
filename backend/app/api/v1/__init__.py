"""API v1 Router Aggregator."""

from fastapi import APIRouter, Depends

from backend.app.api.v1.audit_logs import router as audit_logs_router
from backend.app.api.v1.auth import router as auth_router
from backend.app.api.v1.detect import router as detect_router
from backend.app.api.v1.explain import router as explain_router
from backend.app.api.v1.health import router as health_router
from backend.app.api.v1.history import router as history_router
from backend.app.api.v1.models import router as models_router
from backend.app.api.v1.monitoring import router as monitoring_router
from backend.app.api.v1.rules import router as rules_router
from backend.app.api.v1.users import router as users_router
from backend.app.dependencies.auth import reject_service_auth

api_v1_router = APIRouter()
api_v1_router.include_router(monitoring_router, tags=["Monitoring"])

# Include all sub-routers
api_v1_router.include_router(health_router, tags=["Health & Readiness"], dependencies=[Depends(reject_service_auth)])
api_v1_router.include_router(auth_router, tags=["Authentication"], dependencies=[Depends(reject_service_auth)])
api_v1_router.include_router(users_router, tags=["User Administration"], dependencies=[Depends(reject_service_auth)])
api_v1_router.include_router(history_router, tags=["Detection History"], dependencies=[Depends(reject_service_auth)])
api_v1_router.include_router(audit_logs_router, tags=["Audit Logs"], dependencies=[Depends(reject_service_auth)])
api_v1_router.include_router(detect_router, tags=["Detection"])
api_v1_router.include_router(explain_router, tags=["Explainability"], dependencies=[Depends(reject_service_auth)])
api_v1_router.include_router(rules_router, tags=["Rule Catalog"], dependencies=[Depends(reject_service_auth)])
api_v1_router.include_router(models_router, tags=["Model Information"], dependencies=[Depends(reject_service_auth)])

__all__ = ["api_v1_router"]
