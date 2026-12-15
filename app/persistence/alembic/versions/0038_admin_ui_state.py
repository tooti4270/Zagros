"""Per-admin UI state table (help center + first-run tour).

Revision ID: 0038_admin_ui_state
Revises: 0037_host_rotation

One additive table on the legacy engine, keyed by username (env sudoer
included). Empty on upgrade: every admin sees the first-run tour once
and can tick "don't show again", persisted here. Idempotent create —
fresh installs get the table from create_all metadata. Old images
ignore the table, so rollback is a tag flip.
"""
from __future__ import annotations

from alembic import op  # noqa: F401
import sqlalchemy as sa

revision = "0038_admin_ui_state"
down_revision = "0037_host_rotation"
branch_labels = None
depends_on = None


def _columns():
    return [
        sa.Column("username", sa.String(64), primary_key=True),
        sa.Column("tour_dismissed", sa.Boolean, nullable=False,
                  server_default="0"),
        sa.Column("tour_completed_at", sa.DateTime, nullable=True),
        sa.Column("checklist_dismissed", sa.Boolean, nullable=False,
                  server_default="0"),
        sa.Column("updated_at", sa.DateTime, nullable=True),
    ]


def upgrade() -> None:
    from sqlalchemy import create_engine

    from app.persistence.alembic._legacy import legacy_url

    engine = create_engine(legacy_url())
    try:
        with engine.begin() as conn:
            if "admin_ui_state" not in sa.inspect(conn).get_table_names():
                sa.Table("admin_ui_state", sa.MetaData(),
                         *_columns()).create(conn)
    finally:
        engine.dispose()


def downgrade() -> None:
    pass  # additive table; old code ignores it
