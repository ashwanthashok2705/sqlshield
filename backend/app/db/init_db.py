"""Database Initialization and Initial Administrator Bootstrap."""

import logging

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.config import settings
from backend.app.core.rbac import Role
from backend.app.db.session import AsyncSessionLocal
from backend.app.models.user import AdminUser
from backend.app.repositories.audit_repo import AuditRepository
from backend.app.repositories.user_repo import UserRepository
from backend.app.schemas.user import UserCreateRequest

logger = logging.getLogger(__name__)


class BootstrapError(RuntimeError):
    """Sanitized explicit-bootstrap failure."""


async def init_db(db: AsyncSession | None = None) -> None:
    """Bootstrap the database with initial configuration and default administrator if empty."""
    if not settings.bootstrap_admin_enabled:
        return
    strict = settings.ENVIRONMENT.lower() == "production" or settings.BOOTSTRAP_ADMIN is True
    close_session = False
    try:
        if db is None:
            db = AsyncSessionLocal()
            close_session = True
        # Check if any admin user exists
        stmt = select(func.count(AdminUser.id))
        count = (await db.execute(stmt)).scalar_one()

        if count == 0:
            logger.info("No users found in database. Initializing default administrator account...")
            admin_in = UserCreateRequest(
                username=settings.DEFAULT_ADMIN_USERNAME,
                email=settings.DEFAULT_ADMIN_EMAIL,
                password=settings.DEFAULT_ADMIN_PASSWORD,
                full_name="System Administrator",
                role=Role.ADMIN,
            )
            admin_user = await UserRepository.create(db, admin_in, commit=False)

            # Record audit log
            await AuditRepository.record_event(
                db=db,
                action="USER_BOOTSTRAP",
                entity_type="USER",
                entity_id=str(admin_user.id),
                actor_id=admin_user.id,
                details={"username": admin_user.username, "role": admin_user.role},
                commit=False,
            )
            await db.commit()
            logger.info("Default administrator account successfully created: %s", admin_user.username)
        else:
            logger.debug("Database already contains %d user account(s). Skipping bootstrap.", count)
    except Exception:
        if db is not None:
            try:
                await db.rollback()
            except Exception:
                logger.warning("Administrator bootstrap rollback failed; inspect database availability.")
        logger.warning("Administrator bootstrap failed; inspect database availability and configuration.")
        if strict:
            raise BootstrapError("Explicit administrator bootstrap failed.") from None
    finally:
        if close_session:
            try:
                await db.close()
            except Exception:
                if strict:
                    raise BootstrapError("Administrator bootstrap session cleanup failed.") from None
                logger.warning("Administrator bootstrap session cleanup failed.")
