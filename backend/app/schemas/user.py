"""User Administration Pydantic Request and Response Schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserCreateRequest(BaseModel):
    """Payload to create a new user account."""

    username: str = Field(..., min_length=3, max_length=64, description="Unique username")
    email: EmailStr = Field(..., description="Unique email address")
    password: str = Field(..., min_length=8, max_length=128, description="Initial account password")
    full_name: str | None = Field(None, max_length=128, description="Display name")
    role: str = Field(default="analyst", description="Role: admin, analyst, developer, ml_engineer, viewer")


class UserUpdateRequest(BaseModel):
    """Payload to update an existing user profile."""

    email: EmailStr | None = Field(None, description="Updated email address")
    full_name: str | None = Field(None, max_length=128, description="Updated display name")
    password: str | None = Field(None, min_length=8, max_length=128, description="Updated password")


class UserRoleUpdateRequest(BaseModel):
    """Payload to update user role."""

    role: str = Field(..., description="Role: admin, analyst, developer, ml_engineer, viewer")


class UserStatusUpdateRequest(BaseModel):
    """Payload to activate or deactivate a user account."""

    is_active: bool = Field(..., description="Account activation state")


class UserResponse(BaseModel):
    """Public representation of a user entity."""

    id: uuid.UUID
    username: str
    email: EmailStr
    full_name: str | None = None
    role: str
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class UserListResponse(BaseModel):
    """Paginated collection of users."""

    items: list[UserResponse]
    total: int
    page: int
    size: int
    pages: int
