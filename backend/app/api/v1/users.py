"""User Administration API Endpoints."""

import math
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.rbac import Permission, Role
from backend.app.db.session import get_async_db
from backend.app.dependencies.auth import get_current_user, require_permission
from backend.app.models.user import AdminUser
from backend.app.repositories.audit_repo import AuditRepository
from backend.app.repositories.user_repo import UserRepository
from backend.app.schemas.user import (
    UserCreateRequest,
    UserListResponse,
    UserResponse,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest,
    UserUpdateRequest,
)

router = APIRouter(prefix="/users", tags=["User Administration"])


@router.get("", response_model=UserListResponse)
async def list_users(
    db: Annotated[AsyncSession, Depends(get_async_db)],
    _: Annotated[AdminUser, Depends(require_permission(Permission.USERS_MANAGE))],
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Items per page"),
) -> UserListResponse:
    """List all user accounts with pagination (Admin only)."""
    items, total = await UserRepository.list_users(db, page=page, size=size)
    pages = math.ceil(total / size) if total > 0 else 1

    return UserListResponse(
        items=[UserResponse.model_validate(u) for u in items],
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreateRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(require_permission(Permission.USERS_MANAGE))],
) -> UserResponse:
    """Create a new user account with specified role."""
    client_ip = request.client.host if request.client else None

    # Check for existing username or email
    if await UserRepository.get_by_username(db, payload.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{payload.username}' is already in use",
        )
    if await UserRepository.get_by_email(db, payload.email):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Email '{payload.email}' is already registered",
        )

    # Validate role
    valid_roles = [r.value for r in Role]
    if payload.role.lower() not in valid_roles:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid role '{payload.role}'. Valid roles: {', '.join(valid_roles)}",
        )

    user = await UserRepository.create(db, payload, commit=False)

    await AuditRepository.record_event(
        db=db,
        action="USER_CREATED",
        entity_type="USER",
        entity_id=str(user.id),
        actor_id=current_user.id,
        details={"username": user.username, "email": user.email, "role": user.role},
        ip_address=client_ip,
        commit=False,
    )

    response = UserResponse.model_validate(user)
    await db.commit()
    return response


@router.get("/{user_id}", response_model=UserResponse)
async def get_user_by_id(
    user_id: uuid.UUID,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(get_current_user)],
) -> UserResponse:
    """Retrieve user details by UUID. Users can view their own profile; admins can view any profile."""
    if current_user.id != user_id and current_user.role != Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to view this user account",
        )

    user = await UserRepository.get_by_id(db, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return UserResponse.model_validate(user)


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdateRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(get_current_user)],
) -> UserResponse:
    """Update profile details for a user account."""
    client_ip = request.client.host if request.client else None

    if current_user.id != user_id and current_user.role != Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to update this user account",
        )

    user = await UserRepository.get_by_id(db, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    update_dict = payload.model_dump(exclude_unset=True)
    if not update_dict:
        return UserResponse.model_validate(user)

    # Check email uniqueness if updating email
    if "email" in update_dict and update_dict["email"] != user.email:
        existing = await UserRepository.get_by_email(db, update_dict["email"])
        if existing and existing.id != user.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Email '{update_dict['email']}' is already registered",
            )

    updated_user = await UserRepository.update(db, user, update_dict, commit=False)

    await AuditRepository.record_event(
        db=db,
        action="USER_UPDATED",
        entity_type="USER",
        entity_id=str(updated_user.id),
        actor_id=current_user.id,
        details={"updated_fields": list(update_dict.keys())},
        ip_address=client_ip,
        commit=False,
    )

    response = UserResponse.model_validate(updated_user)
    await db.commit()
    return response


@router.patch("/{user_id}/roles", response_model=UserResponse)
async def update_user_role(
    user_id: uuid.UUID,
    payload: UserRoleUpdateRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(require_permission(Permission.ROLES_MANAGE))],
) -> UserResponse:
    """Update a user's role (Admin only)."""
    client_ip = request.client.host if request.client else None

    # Validate role
    valid_roles = [r.value for r in Role]
    new_role = payload.role.lower()
    if new_role not in valid_roles:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid role '{payload.role}'. Valid roles: {', '.join(valid_roles)}",
        )

    user = await UserRepository.get_by_id(db, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Prevent admin from demoting themselves to avoid accidental lockout
    if user.id == current_user.id and new_role != Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot demote their own account",
        )

    old_role = user.role
    updated_user = await UserRepository.update(db, user, {"role": new_role}, commit=False)

    await AuditRepository.record_event(
        db=db,
        action="ROLE_UPDATED",
        entity_type="USER",
        entity_id=str(updated_user.id),
        actor_id=current_user.id,
        details={"previous_role": old_role, "new_role": new_role},
        ip_address=client_ip,
        commit=False,
    )

    response = UserResponse.model_validate(updated_user)
    await db.commit()
    return response


@router.patch("/{user_id}/status", response_model=UserResponse)
async def update_user_status(
    user_id: uuid.UUID,
    payload: UserStatusUpdateRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
    current_user: Annotated[AdminUser, Depends(require_permission(Permission.USERS_MANAGE))],
) -> UserResponse:
    """Activate or deactivate a user account (Admin only)."""
    client_ip = request.client.host if request.client else None

    user = await UserRepository.get_by_id(db, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Prevent admin from deactivating their own account
    if user.id == current_user.id and not payload.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account",
        )

    updated_user = await UserRepository.update(db, user, {"is_active": payload.is_active}, commit=False)

    if not payload.is_active:
        # Revoke all active sessions upon deactivation
        await UserRepository.revoke_all_user_tokens(db, updated_user.id, commit=False)

    await AuditRepository.record_event(
        db=db,
        action="STATUS_UPDATED",
        entity_type="USER",
        entity_id=str(updated_user.id),
        actor_id=current_user.id,
        details={"is_active": payload.is_active},
        ip_address=client_ip,
        commit=False,
    )

    response = UserResponse.model_validate(updated_user)
    await db.commit()
    return response
