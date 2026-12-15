"""Per-admin token epoch on the LEGACY admins table (§1 M8).

Revision ID: 0033_admin_token_epoch
Revises: 0032_node_expected_fingerprint

Admin JWTs embed the admin's token epoch; bumping it revokes every
outstanding token without a password change. The env sudoer has no
legacy row — its epoch lives in the platform settings KV instead, so
this revision only adds the column for DB admins. Same splitting
contract as 0004: idempotent ALTER on the legacy engine; fresh
installs already carry the column via create_all.
"""
from __future__ import annotations

from alembic import op  # noqa: F401

revision = "0033_admin_token_epoch"
down_revision = "0032_node_expected_fingerprint"
branch_labels = None
depends_on = None


def _existing_columns(conn, table: str) -> set[str]:
    from sqlalchemy import inspect

    return {c["name"] for c in inspect(conn).get_columns(table)}


def upgrade() -> None:
    from sqlalchemy import create_engine, text

    from app.persistence.alembic._legacy import legacy_url, table as _t

    engine = create_engine(legacy_url())
    try:
        with engine.begin() as conn:
            if "token_epoch" not in _existing_columns(conn, _t("admins")):
                conn.execute(text(
                    f"ALTER TABLE {_t('admins')} ADD COLUMN "
                    "token_epoch INTEGER NOT NULL DEFAULT 0"))
    finally:
        engine.dispose()


def downgrade() -> None:
    from sqlalchemy import create_engine, text

    from app.persistence.alembic._legacy import legacy_url, table as _t

    engine = create_engine(legacy_url())
    try:
        with engine.begin() as conn:
            if "token_epoch" in _existing_columns(conn, _t("admins")):
                conn.execute(text(
                    f"ALTER TABLE {_t('admins')} DROP COLUMN token_epoch"))
    finally:
        engine.dispose()
