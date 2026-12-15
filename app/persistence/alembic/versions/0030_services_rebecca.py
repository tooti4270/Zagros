"""Rebecca Services schema (seam map §1.0, §4) — Block A.

Revision ID: 0030_services_rebecca
Revises: 0029_usage_factors

Platform store (this revision's own bind):
  * ``rhosts``         — Rebecca host wrapper over one presentation row (§4)
  * ``services``       — Rebecca services 1:1 (NO data_limit column)
  * ``service_admins`` — per-assignee links (admin_id = LEGACY admins.id,
                         plain integer, O-6)
  * ``service_hosts``  — ordered membership (service × rhost)
  * ``users.service_id`` / ``users.service_limit_disabled_at`` — platform
                         mirrors of the legacy columns (legacy is truth)

Legacy store (separate engine, same splitting contract as 0004/0026 —
idempotent ADD COLUMN through the marker-aware ``_legacy`` helpers; the
seam map's "Alembic in app/db/migrations" is superseded by this repo's own
contract: alembic.ini states the legacy migration chain is untouched and
superseded, and every post-fork legacy column — 0004, 0006, 0022, 0026 —
landed through THIS chain):
  * ``users.service_id`` INTEGER NULL (+ index)
  * ``users.service_limit_disabled_at`` DATETIME NULL
  * ``admins.use_service_limits`` BOOLEAN NOT NULL DEFAULT 0

Fresh installs get every column/table from create_all(metadata), so each
step here is existence-guarded and a no-op there.
"""
from __future__ import annotations

from alembic import op  # noqa: F401
import sqlalchemy as sa

revision = "0030_services_rebecca"
down_revision = "0029_usage_factors"
branch_labels = None
depends_on = None

_PLATFORM_TABLES = ("rhosts", "services", "service_admins", "service_hosts")
_USER_COLUMNS = (
    ("service_id", sa.Integer()),
    ("service_limit_disabled_at", sa.DateTime(timezone=True)),
)

_LEGACY_USER_COLUMNS = (
    ("service_id", "INTEGER"),
    ("service_limit_disabled_at", "DATETIME"),
)
_LEGACY_ADMIN_COLUMNS = (
    ("use_service_limits", "BOOLEAN NOT NULL DEFAULT 0"),
)
_LEGACY_MYSQL_FIX = {
    "use_service_limits": "TINYINT(1) NOT NULL DEFAULT 0",
}


def _existing_tables(conn) -> set[str]:
    from sqlalchemy import inspect

    return set(inspect(conn).get_table_names())


def _existing_columns(conn, table: str) -> set[str]:
    from sqlalchemy import inspect

    return {c["name"] for c in inspect(conn).get_columns(table)}


def _create_platform_tables() -> None:
    from app.persistence.models import (
        RHostModel,
        ServiceAdminModel,
        ServiceHostModel,
        ServiceModel,
    )

    conn = op.get_bind()
    existing = _existing_tables(conn)
    for model in (RHostModel, ServiceModel, ServiceAdminModel, ServiceHostModel):
        if model.__tablename__ not in existing:
            model.__table__.create(conn)


def _legacy_upgrade() -> None:
    from sqlalchemy import create_engine

    from app.persistence.alembic._legacy import legacy_url as _shared
    from app.persistence.alembic._legacy import table as _t

    engine = create_engine(_shared())
    mysql = engine.dialect.name in ("mysql", "mariadb")
    try:
        with engine.begin() as conn:
            users = _t("users")
            admins = _t("admins")
            existing_users = _existing_columns(conn, users)
            for name, ddl in _LEGACY_USER_COLUMNS:
                if name not in existing_users:
                    conn.execute(sa.text(
                        f"ALTER TABLE {users} ADD COLUMN {name} {ddl}"))
            existing_admins = _existing_columns(conn, admins)
            for name, ddl in _LEGACY_ADMIN_COLUMNS:
                if name not in existing_admins:
                    if mysql:
                        ddl = _LEGACY_MYSQL_FIX.get(name, ddl)
                    conn.execute(sa.text(
                        f"ALTER TABLE {admins} ADD COLUMN {name} {ddl}"))
            index_name = f"ix_{users}_service_id"
            existing_indexes = {
                i["name"] for i in sa.inspect(conn).get_indexes(users)}
            if index_name not in existing_indexes:
                conn.execute(sa.text(
                    f"CREATE INDEX {index_name} ON {users} (service_id)"))
    finally:
        engine.dispose()


def upgrade() -> None:
    _create_platform_tables()
    conn = op.get_bind()
    existing = _existing_columns(conn, "users")
    for name, ddl in _USER_COLUMNS:
        if name not in existing:
            op.add_column("users", sa.Column(name, ddl, nullable=True))
    index_names = {i["name"] for i in sa.inspect(conn).get_indexes("users")}
    if "ix_users_service_id" not in index_names:
        op.create_index("ix_users_service_id", "users", ["service_id"])
    _legacy_upgrade()


def downgrade() -> None:
    conn = op.get_bind()
    index_names = {i["name"] for i in sa.inspect(conn).get_indexes("users")}
    if "ix_users_service_id" in index_names:
        op.drop_index("ix_users_service_id", table_name="users")
    existing = _existing_columns(conn, "users")
    for name, _ddl in reversed(_USER_COLUMNS):
        if name in existing:
            op.drop_column("users", name)
    existing_tables = _existing_tables(conn)
    for table in reversed(_PLATFORM_TABLES):
        if table in existing_tables:
            op.drop_table(table)
    # Legacy columns are intentionally left in place on downgrade (the
    # 0004/0026 contract: derived configuration, harmless when unread).
