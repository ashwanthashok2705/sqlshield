"""SQLAlchemy Database Engine and Session Management (Sync & Async)."""

import logging
from collections.abc import AsyncGenerator, Generator

from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from backend.app.core.config import settings
from backend.app.core.request_logging import failure_diagnostics

logger = logging.getLogger("sqlshield.db")

# Synchronous SQLAlchemy engine (used by Alembic and sync tools)
engine = create_engine(
    settings.sync_database_url,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    echo=False,
)

# Synchronous session factory
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

# Asynchronous SQLAlchemy engine (used by FastAPI async dependencies)
if settings.ENVIRONMENT in ("test", "testing"):
    async_engine = create_async_engine(
        settings.async_database_url,
        poolclass=NullPool,
        echo=False,
    )
else:
    async_engine = create_async_engine(
        settings.async_database_url,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        echo=False,
    )

# Asynchronous session factory
AsyncSessionLocal = async_sessionmaker(
    bind=async_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


def get_db() -> Generator[Session, None, None]:
    """Dependency that yields a synchronous database session and safely closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


async def get_async_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency that yields an asynchronous database session and safely closes it."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def check_database_connectivity() -> bool:
    """Check whether PostgreSQL database is accessible via async engine."""
    try:
        async with async_engine.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            return result.scalar() == 1
    except Exception:
        logger.warning("Database connectivity check failed: %s", failure_diagnostics("database_connectivity"))
        return False
