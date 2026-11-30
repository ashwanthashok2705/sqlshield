"""Concurrency and Row-Level Locking Integration Tests for Refresh Token Rotation (SEC-P9-002).

Verifies PostgreSQL row-level locking (SELECT ... FOR UPDATE) under concurrent rotation requests.
Tests against the live PostgreSQL database to guarantee strict transaction isolation and race prevention.
"""

import asyncio
import uuid
import httpx
from httpx import ASGITransport
import pytest
from sqlalchemy import select

from backend.app.core.config import settings
from backend.app.core.security import hash_token
from backend.app.db.session import AsyncSessionLocal
from backend.app.main import app
from backend.app.models.audit import AuditLog
from backend.app.models.refresh_token import RefreshToken


@pytest.mark.asyncio
async def test_concurrent_refresh_token_rotation_row_locking() -> None:
    """Verify that two concurrent refresh requests using the identical token result in exactly

    one success and one 401 rejection with proper replay detection and consistent database state.
    """
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Login to obtain a valid initial refresh token
        login_resp = await client.post(
            "/api/v1/auth/login",
            json={
                "username": settings.DEFAULT_ADMIN_USERNAME,
                "password": settings.DEFAULT_ADMIN_PASSWORD,
            },
        )
        assert login_resp.status_code == 200, f"Login failed: {login_resp.text}"
        initial_refresh_token = login_resp.json()["refresh_token"]
        initial_hash = hash_token(initial_refresh_token)

        # Verify initial token exists in PostgreSQL and is unrevoked
        async with AsyncSessionLocal() as session:
            stmt = select(RefreshToken).where(RefreshToken.token_hash == initial_hash)
            initial_record = (await session.execute(stmt)).scalar_one_or_none()
            assert initial_record is not None
            assert initial_record.is_revoked is False
            user_id = initial_record.user_id

        # 2. Fire TWO concurrent refresh requests presenting the identical refresh token
        payload = {"refresh_token": initial_refresh_token}

        async def send_refresh():
            # Use separate AsyncClient sessions to simulate distinct concurrent client HTTP connections
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
                return await c.post("/api/v1/auth/refresh", json=payload)

        # Launch simultaneously in event loop
        resp_1, resp_2 = await asyncio.gather(send_refresh(), send_refresh())

        status_codes = [resp_1.status_code, resp_2.status_code]

        # 3. Verify that only one request succeeds (200) and the other is rejected (401)
        assert 200 in status_codes, f"Expected one 200 success, got: {status_codes}"
        assert 401 in status_codes, f"Expected one 401 rejection, got: {status_codes}"

        success_resp = resp_1 if resp_1.status_code == 200 else resp_2
        failed_resp = resp_2 if resp_1.status_code == 200 else resp_1

        success_data = success_resp.json()
        assert "access_token" in success_data
        assert "refresh_token" in success_data
        assert success_data["refresh_token"] != initial_refresh_token

        failed_data = failed_resp.json()
        assert "revoked" in failed_data["detail"].lower()

        # 4. Inspect PostgreSQL state to verify database token relationships remain consistent
        async with AsyncSessionLocal() as session:
            # Query original token
            stmt_orig = select(RefreshToken).where(RefreshToken.token_hash == initial_hash)
            orig_record = (await session.execute(stmt_orig)).scalar_one()
            assert orig_record.is_revoked is True
            assert orig_record.replaced_by is not None
            replacement_id = orig_record.replaced_by

            # Verify the replacement token was created
            stmt_repl = select(RefreshToken).where(RefreshToken.id == replacement_id)
            repl_record = (await session.execute(stmt_repl)).scalar_one_or_none()
            assert repl_record is not None
            assert repl_record.user_id == user_id

            # 5. Verify replay detection behavior:
            # The second concurrent request detected reuse of the revoked token and triggered global revocation
            stmt_audit = (
                select(AuditLog)
                .where(
                    AuditLog.action == "REFRESH_REUSE_DETECTED",
                    AuditLog.entity_id == str(user_id),
                )
                .order_by(AuditLog.timestamp.desc())
            )
            audit_entry = (await session.execute(stmt_audit)).scalars().first()
            assert audit_entry is not None, "Audit event REFRESH_REUSE_DETECTED must be recorded"

        # 6. Verify subsequent attempt to reuse the original token is rejected
        subsequent_resp = await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": initial_refresh_token},
        )
        assert subsequent_resp.status_code == 401
