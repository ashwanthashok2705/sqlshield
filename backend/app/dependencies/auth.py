"""Authentication and Role-Based Access Control FastAPI Dependencies."""

import hmac
import re
import uuid
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.config import settings
from backend.app.core.rbac import Permission, has_permission
from backend.app.core.security import decode_access_token
from backend.app.db.session import get_async_db
from backend.app.models.user import AdminUser


# HTTP Bearer scheme with auto_error=False to support optional authentication
class BoundedHTTPBearer(HTTPBearer):
    """Reject ambiguous/oversized credentials consistently before JWT decoding."""

    async def __call__(self, request: Request) -> HTTPAuthorizationCredentials | None:
        values = request.headers.getlist("authorization")
        if values and (
            len(values) != 1
            or len(values[0]) > 4103
            or re.fullmatch(r"Bearer [^\s,]+", values[0], flags=re.IGNORECASE) is None
        ):
            raise HTTPException(401, "Could not validate credentials", headers={"WWW-Authenticate": "Bearer"})
        return await super().__call__(request)


http_bearer = BoundedHTTPBearer(auto_error=False)


async def reject_service_auth(request: Request) -> None:
    """Service credentials are accepted exclusively by detection routes."""
    if request.headers.getlist("x-sqlshield-service-key"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def get_optional_current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(http_bearer)],
    db: Annotated[AsyncSession, Depends(get_async_db)],
) -> AdminUser | None:
    """Authenticate detection callers without creating user identities for services."""
    authorization = request.headers.getlist("authorization")
    service_keys = request.headers.getlist("x-sqlshield-service-key")
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if service_keys:
        if authorization or len(service_keys) != 1 or re.fullmatch(r"[A-Za-z0-9_-]{43,128}", service_keys[0]) is None:
            raise credentials_exception
        # Evaluate every configured slot; no early return identifies the rotation slot.
        matched = False
        for key in settings.DETECTION_SERVICE_KEYS:
            matched |= hmac.compare_digest(service_keys[0], key.get_secret_value())
        if not matched:
            raise credentials_exception
        request.state.detection_origin = "service"
        return None
    if not authorization:
        if settings.ALLOW_ANONYMOUS_DETECTION and settings.ENVIRONMENT in {"development", "demo", "testing"}:
            request.state.detection_origin = "anonymous"
            return None
        raise credentials_exception
    # HTTPBearer(auto_error=False) also returns None for malformed headers.
    # Reject duplicate headers and proxy-combined values rather than choosing one.
    if (
        len(authorization) != 1
        or re.fullmatch(r"Bearer [^\s,]+", authorization[0], flags=re.IGNORECASE) is None
        or not credentials
        or not credentials.credentials
    ):
        raise credentials_exception

    try:
        payload = decode_access_token(credentials.credentials)
        user_id_str: str | None = payload.get("sub")
        if not isinstance(user_id_str, str) or not user_id_str:
            raise credentials_exception
        user_id = uuid.UUID(user_id_str)
    except (JWTError, ValueError):
        raise credentials_exception from None

    query = select(AdminUser).where(AdminUser.id == user_id)
    result = await db.execute(query)
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise credentials_exception
    request.state.detection_origin = "user"
    return user


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(http_bearer)],
    db: Annotated[AsyncSession, Depends(get_async_db)],
) -> AdminUser:
    """Retrieve the currently authenticated AdminUser.

    Raises:
        HTTPException: 401 UNAUTHORIZED if missing, invalid, expired, or inactive.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not credentials or not credentials.credentials:
        raise credentials_exception

    try:
        payload = decode_access_token(credentials.credentials)
        user_id_str: str | None = payload.get("sub")
        if not user_id_str:
            raise credentials_exception
        user_id = uuid.UUID(user_id_str)
    except (JWTError, ValueError):
        raise credentials_exception from None

    query = select(AdminUser).where(AdminUser.id == user_id)
    result = await db.execute(query)
    user = result.scalar_one_or_none()

    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    return user


def require_role(*roles: str):
    """Dependency factory restricting access to users with one of the specified roles."""

    async def role_checker(
        current_user: Annotated[AdminUser, Depends(get_current_user)],
    ) -> AdminUser:
        if current_user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation not permitted. Required roles: {', '.join(roles)}",
            )
        return current_user

    return role_checker


def require_permission(permission: Permission | str):
    """Dependency factory restricting access to users whose role possesses the specified permission."""

    async def permission_checker(
        current_user: Annotated[AdminUser, Depends(get_current_user)],
    ) -> AdminUser:
        if not has_permission(current_user.role, permission):
            perm_name = permission.value if isinstance(permission, Permission) else permission
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation not permitted. Required permission: {perm_name}",
            )
        return current_user

    return permission_checker
