"""Authentication API Endpoints."""

from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.analysis import password_workload
from backend.app.core.config import settings
from backend.app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_token,
    verify_password,
)
from backend.app.core.session_policy import refresh_session_allowed
from backend.app.db.session import get_async_db
from backend.app.dependencies.auth import get_current_user
from backend.app.models.user import AdminUser
from backend.app.repositories.audit_repo import AuditRepository
from backend.app.repositories.user_repo import UserRepository
from backend.app.schemas.auth import (
    LoginRequest,
    RefreshTokenRequest,
    TokenResponse,
    UserProfileResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
) -> TokenResponse:
    """Authenticate user with username/email and password, issuing access and refresh tokens."""
    client_ip = request.client.host if request.client else None
    user = await UserRepository.get_by_identifier(db, payload.username)

    if not user or not await password_workload.run(
        verify_password, plain_password=payload.password, hashed_password=user.password_hash
    ):
        await AuditRepository.record_event(
            db=db,
            action="LOGIN_FAILED",
            entity_type="AUTH",
            entity_id=payload.username,
            actor_id=user.id if user else None,
            details={"reason": "Invalid credentials", "identifier": payload.username},
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        await AuditRepository.record_event(
            db=db,
            action="LOGIN_BLOCKED_INACTIVE",
            entity_type="USER",
            entity_id=str(user.id),
            actor_id=user.id,
            details={"username": user.username},
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    # Update last login timestamp
    await UserRepository.update_last_login(db, user)

    # Generate JWT access token
    access_token = create_access_token(subject=user.id, role=user.role)

    # Generate and store refresh token
    raw_refresh_token = generate_refresh_token()
    token_hash = hash_token(raw_refresh_token)
    expires_at = datetime.now(UTC) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    await UserRepository.store_refresh_token(
        db=db,
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expires_at,
    )

    # Audit log
    await AuditRepository.record_event(
        db=db,
        action="LOGIN_SUCCESS",
        entity_type="AUTH",
        entity_id=str(user.id),
        actor_id=user.id,
        details={"username": user.username, "role": user.role},
        ip_address=client_ip,
    )

    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(
    payload: RefreshTokenRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
) -> TokenResponse:
    """Rotate and exchange an existing refresh token for a new access & refresh token pair."""
    client_ip = request.client.host if request.client else None
    incoming_hash = hash_token(payload.refresh_token)

    # Acquire exclusive row-level lock on the refresh token row to prevent concurrency races (SEC-P9-002)
    token_record = await UserRepository.get_refresh_token(db, incoming_hash, for_update=True)
    if not token_record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    # Hard incident rotation must reject legacy sessions before any issuance,
    # reuse-revocation or audit mutation. Keep row locks/rollback behavior intact.
    if not refresh_session_allowed(getattr(token_record, "created_at", None), settings.AUTH_SESSION_NOT_BEFORE):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session requires reauthentication")

    # Reuse detection: if an already-revoked token is used again, revoke all tokens for this user
    if token_record.is_revoked:
        await UserRepository.revoke_all_user_tokens(db, token_record.user_id)
        await AuditRepository.record_event(
            db=db,
            action="REFRESH_REUSE_DETECTED",
            entity_type="AUTH",
            entity_id=str(token_record.user_id),
            actor_id=token_record.user_id,
            details={"warning": "Revoked session reuse detected. Revoking all sessions."},
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
        )

    # Check expiration
    if token_record.expires_at <= datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token expired",
        )

    user = await UserRepository.get_by_id(db, token_record.user_id)
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or not found",
        )

    # Issue new refresh token & rotate old one atomically within the locked transaction
    new_raw_refresh = generate_refresh_token()
    new_token_hash = hash_token(new_raw_refresh)
    new_expires_at = datetime.now(UTC) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    await UserRepository.rotate_refresh_token_atomic(
        db=db,
        old_token=token_record,
        user_id=user.id,
        new_token_hash=new_token_hash,
        new_expires_at=new_expires_at,
    )

    new_access_token = create_access_token(subject=user.id, role=user.role)

    await AuditRepository.record_event(
        db=db,
        action="TOKEN_REFRESH",
        entity_type="AUTH",
        entity_id=str(user.id),
        actor_id=user.id,
        details={"username": user.username},
        ip_address=client_ip,
    )

    return TokenResponse(
        access_token=new_access_token,
        refresh_token=new_raw_refresh,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    current_user: Annotated[AdminUser, Depends(get_current_user)],
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    payload: RefreshTokenRequest | None = None,
) -> dict[str, str]:
    """Logout current user and revoke their refresh token(s)."""
    client_ip = request.client.host if request.client else None

    if payload and payload.refresh_token:
        incoming_hash = hash_token(payload.refresh_token)
        token_record = await UserRepository.get_refresh_token(db, incoming_hash)
        if token_record and token_record.user_id == current_user.id:
            await UserRepository.revoke_refresh_token(db, token_record)
    else:
        # Revoke all tokens for user
        await UserRepository.revoke_all_user_tokens(db, current_user.id)

    await AuditRepository.record_event(
        db=db,
        action="LOGOUT",
        entity_type="AUTH",
        entity_id=str(current_user.id),
        actor_id=current_user.id,
        details={"username": current_user.username},
        ip_address=client_ip,
    )

    return {"detail": "Successfully logged out"}


@router.get("/me", response_model=UserProfileResponse)
async def get_current_user_profile(
    current_user: Annotated[AdminUser, Depends(get_current_user)],
) -> UserProfileResponse:
    """Retrieve profile and role information for the currently authenticated user."""
    return UserProfileResponse.model_validate(current_user)
