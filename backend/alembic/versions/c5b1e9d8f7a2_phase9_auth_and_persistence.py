"""Phase 9 Auth and Detection Persistence Schema Migration

Revision ID: c5b1e9d8f7a2
Revises: 44d34a9250be
Create Date: 2026-11-11 11:47:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'c5b1e9d8f7a2'
down_revision: str | None = '44d34a9250be'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Add full_name and last_login_at to admin_users
    op.add_column('admin_users', sa.Column('full_name', sa.String(length=128), nullable=True))
    op.add_column('admin_users', sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True))

    # 2. Add request_id and user_id to detection_logs
    op.add_column('detection_logs', sa.Column('request_id', sa.String(length=64), nullable=True))
    op.add_column('detection_logs', sa.Column('user_id', sa.UUID(), nullable=True))
    op.create_index(op.f('ix_detection_logs_request_id'), 'detection_logs', ['request_id'], unique=False)
    op.create_index(op.f('ix_detection_logs_user_id'), 'detection_logs', ['user_id'], unique=False)
    op.create_foreign_key(
        'fk_detection_logs_user_id_admin_users',
        'detection_logs',
        'admin_users',
        ['user_id'],
        ['id'],
        ondelete='SET NULL'
    )

    # 3. Create refresh_tokens table
    op.create_table(
        'refresh_tokens',
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('is_revoked', sa.Boolean(), nullable=False),
        sa.Column('replaced_by', sa.UUID(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['admin_users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_refresh_tokens_token_hash'), 'refresh_tokens', ['token_hash'], unique=True)
    op.create_index(op.f('ix_refresh_tokens_user_id'), 'refresh_tokens', ['user_id'], unique=False)
    op.create_index(op.f('ix_refresh_tokens_expires_at'), 'refresh_tokens', ['expires_at'], unique=False)
    op.create_index(op.f('ix_refresh_tokens_is_revoked'), 'refresh_tokens', ['is_revoked'], unique=False)


def downgrade() -> None:
    # 1. Drop refresh_tokens table
    op.drop_index(op.f('ix_refresh_tokens_is_revoked'), table_name='refresh_tokens')
    op.drop_index(op.f('ix_refresh_tokens_expires_at'), table_name='refresh_tokens')
    op.drop_index(op.f('ix_refresh_tokens_user_id'), table_name='refresh_tokens')
    op.drop_index(op.f('ix_refresh_tokens_token_hash'), table_name='refresh_tokens')
    op.drop_table('refresh_tokens')

    # 2. Revert detection_logs columns and foreign key
    op.drop_constraint('fk_detection_logs_user_id_admin_users', 'detection_logs', type_='foreignkey')
    op.drop_index(op.f('ix_detection_logs_user_id'), table_name='detection_logs')
    op.drop_index(op.f('ix_detection_logs_request_id'), table_name='detection_logs')
    op.drop_column('detection_logs', 'user_id')
    op.drop_column('detection_logs', 'request_id')

    # 3. Revert admin_users columns
    op.drop_column('admin_users', 'last_login_at')
    op.drop_column('admin_users', 'full_name')
