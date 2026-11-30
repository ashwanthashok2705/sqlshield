"""User and Refresh Token Database Repository."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.analysis import password_workload
from backend.app.core.security import get_password_hash
from backend.app.models.refresh_token import RefreshToken
from backend.app.models.user import AdminUser
from backend.app.schemas.user import UserCreateRequest


class UserRepository:
    """Async repository for AdminUser and RefreshToken persistence operations."""

    @staticmethod
    async def get_by_id(db: AsyncSession, user_id: uuid.UUID) -> AdminUser | None:
        """Fetch user by primary key."""
        stmt = select(AdminUser).where(AdminUser.id == user_id)
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_username(db: AsyncSession, username: str) -> AdminUser | None:
        """Fetch user by unique username (case-insensitive search)."""
        stmt = select(AdminUser).where(func.lower(AdminUser.username) == username.strip().lower())
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_email(db: AsyncSession, email: str) -> AdminUser | None:
        """Fetch user by unique email address (case-insensitive search)."""
        stmt = select(AdminUser).where(func.lower(AdminUser.email) == email.strip().lower())
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_identifier(db: AsyncSession, identifier: str) -> AdminUser | None:
        """Fetch user by either username or email address."""
        cleaned = identifier.strip().lower()
        stmt = select(AdminUser).where(
            (func.lower(AdminUser.username) == cleaned) | (func.lower(AdminUser.email) == cleaned)
        )
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def create(db: AsyncSession, user_in: UserCreateRequest, *, commit: bool = True) -> AdminUser:
        """Create a new user with an Argon2id hashed password."""
        hashed_password = await password_workload.run(get_password_hash, password=user_in.password)
        user = AdminUser(
            id=uuid.uuid4(),
            username=user_in.username.strip(),
            email=user_in.email.strip().lower(),
            password_hash=hashed_password,
            full_name=user_in.full_name.strip() if user_in.full_name else None,
            role=user_in.role.lower(),
            is_active=True,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        db.add(user)
        if commit:
            await db.commit()
            await db.refresh(user)
        else:
            await db.flush()
        return user

    @staticmethod
    async def update(
        db: AsyncSession,
        user: AdminUser,
        update_data: dict,
        *,
        commit: bool = True,
    ) -> AdminUser:
        """Update fields on an existing user."""
        for field, value in update_data.items():
            if field == "password" and value is not None:
                user.password_hash = await password_workload.run(get_password_hash, password=value)
            elif field == "email" and value is not None:
                user.email = value.strip().lower()
            elif field == "username" and value is not None:
                user.username = value.strip()
            elif hasattr(user, field) and value is not None:
                setattr(user, field, value)

        user.updated_at = datetime.now(UTC)
        if commit:
            await db.commit()
            await db.refresh(user)
        else:
            await db.flush()
        return user

    @staticmethod
    async def update_last_login(db: AsyncSession, user: AdminUser) -> None:
        """Update user's last login timestamp."""
        user.last_login_at = datetime.now(UTC)
        await db.commit()

    @staticmethod
    async def list_users(
        db: AsyncSession,
        page: int = 1,
        size: int = 20,
    ) -> tuple[list[AdminUser], int]:
        """Fetch a paginated list of users and total count."""
        count_stmt = select(func.count(AdminUser.id))
        total = (await db.execute(count_stmt)).scalar_one()

        offset = (page - 1) * size
        stmt = select(AdminUser).order_by(AdminUser.created_at.desc()).offset(offset).limit(size)
        result = await db.execute(stmt)
        items = list(result.scalars().all())
        return items, total

    # --- Refresh Token Methods ---

    @staticmethod
    async def store_refresh_token(
        db: AsyncSession,
        user_id: uuid.UUID,
        token_hash: str,
        expires_at: datetime,
    ) -> RefreshToken:
        """Persist a new refresh token hash."""
        token_record = RefreshToken(
            id=uuid.uuid4(),
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            is_revoked=False,
            created_at=datetime.now(UTC),
        )
        db.add(token_record)
        await db.commit()
        await db.refresh(token_record)
        return token_record

    @staticmethod
    async def get_refresh_token(
        db: AsyncSession,
        token_hash: str,
        for_update: bool = False,
    ) -> RefreshToken | None:
        """Retrieve a refresh token record by its cryptographic hash.

        Args:
            db: Async database session
            token_hash: Cryptographic SHA-256 hash of the token
            for_update: If True, acquire a PostgreSQL row-level exclusive lock (FOR UPDATE)
                to prevent race conditions during rotation (SEC-P9-002).
        """
        stmt = select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        if for_update:
            stmt = stmt.with_for_update()
        result = await db.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def rotate_refresh_token_atomic(
        db: AsyncSession,
        old_token: RefreshToken,
        user_id: uuid.UUID,
        new_token_hash: str,
        new_expires_at: datetime,
    ) -> RefreshToken:
        """Atomically create a replacement refresh token and revoke the old token (SEC-P9-002).

        Ensures both operations occur within the same transaction and lock boundary.
        """
        new_token_record = RefreshToken(
            id=uuid.uuid4(),
            user_id=user_id,
            token_hash=new_token_hash,
            expires_at=new_expires_at,
            is_revoked=False,
            created_at=datetime.now(UTC),
        )
        db.add(new_token_record)

        old_token.is_revoked = True
        old_token.replaced_by = new_token_record.id

        await db.commit()
        await db.refresh(new_token_record)
        return new_token_record

    @staticmethod
    async def revoke_refresh_token(
        db: AsyncSession,
        token_record: RefreshToken,
        replaced_by: uuid.UUID | None = None,
    ) -> None:
        """Revoke a refresh token, optionally linking it to its rotating replacement."""
        token_record.is_revoked = True
        token_record.replaced_by = replaced_by
        await db.commit()

    @staticmethod
    async def revoke_all_user_tokens(
        db: AsyncSession,
        user_id: uuid.UUID,
        *,
        commit: bool = True,
    ) -> None:
        """Revoke all active refresh tokens for a user (e.g., on password reset or global logout)."""
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.is_revoked == False)  # noqa: E712 - SQL expression
            .values(is_revoked=True)
        )
        await db.execute(stmt)
        if commit:
            await db.commit()
