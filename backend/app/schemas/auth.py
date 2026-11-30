"""Authentication Pydantic Request and Response Schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class LoginRequest(BaseModel):
    """User login credential payload."""

    username: str = Field(..., min_length=3, max_length=64, description="Username or email")
    password: str = Field(..., min_length=8, max_length=128, description="Account password")


class TokenResponse(BaseModel):
    """JWT access and refresh token pair."""

    access_token: str = Field(..., description="Signed JWT access token")
    refresh_token: str = Field(..., description="Opaque refresh token string")
    token_type: str = Field(default="bearer", description="Token scheme type")
    expires_in: int = Field(..., description="Access token lifetime in seconds")


class RefreshTokenRequest(BaseModel):
    """Payload to exchange a refresh token for a fresh token pair."""

    refresh_token: str = Field(..., min_length=1, max_length=128, description="Valid opaque refresh token string")


class UserProfileResponse(BaseModel):
    """Current authenticated user profile representation."""

    id: uuid.UUID
    username: str
    email: EmailStr
    full_name: str | None = None
    role: str
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
