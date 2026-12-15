"""Rebecca Clients schema (seam map §2) — Block B.

Revision ID: 0031_clients_rebecca
Revises: 0030_services_rebecca

Platform store (this revision's own bind):
  * ``users.credential_key`` — mirror of the legacy column (§2.3).

Legacy store (separate engine, same splitting contract as 0030 —
idempotent, existence-guarded, marker-aware via ``_legacy`` helpers):
  * ``users.credential_key`` VARCHAR(64) NULL (§2.3, C-3)
  * ``users.telegram_id`` / ``users.contact_number`` VARCHAR(64) NULL
    (§2.1, C-7)
  * ``users.group_id`` INTEGER NULL (§2.7, C-6 label group)
  * ``next_plans.position`` / ``trigger_on`` / ``start_on_first_connect``
    / ``increase_data_limit`` (§2.6, C-1 list semantics)
  * ``label_groups`` + ``user_tags`` tables (§2.7, C-6 / R-3)

Fresh installs get every column/table from create_all(metadata), so
each step here is existence-guarded and a no-op there.
"""
from __future__ import annotations

from alembic import op  # noqa: F401
import sqlalchemy as sa

revision = "0031_clients_rebecca"
down_revision = "0030_services_rebecca"
branch_labels = None
depends_on = None

_LEGACY_USER_COLUMNS = (
    ("credential_key", "VARCHAR(64)"),
    ("telegram_id", "VARCHAR(64)"),
    ("contact_number", "VARCHAR(64)"),
    ("group_id", "INTEGER"),
)

_LEGACY_NEXT_PLAN_COLUMNS = (
    ("position", "INTEGER NOT NULL DEFAULT 0"),
    ("trigger_on", "VARCHAR(16) NOT NULL DEFAULT 'either'"),
    ("start_on_first_connect", "BOOLEAN NOT NULL DEFAULT 0"),
    ("increase_data_limit", "BOOLEAN NOT NULL DEFAULT 0"),
)

_LEGACY_MYSQL_FIX = {
    "start_on_first_connect": "TINYINT(1) NOT NULL DEFAULT 0",
    "increase_data_limit": "TINYINT(1) NOT NULL DEFAULT 0",
}


def _existing_columns(conn, table: str) -> set[str]:
    from sqlalchemy import inspect

    return {c["name"] for c in inspect(conn).get_columns(table)}


def _legacy_upgrade() -> None:
    from sqlalchemy import create_engine

    from app.persistence.alembic._legacy import legacy_url as _shared
    from app.persistence.alembic._legacy import table as _t

    engine = create_engine(_shared())
    mysql = engine.dialect.name in ("mysql", "mariadb")
    try:
        with engine.begin() as conn:
            users = _t("users")
            existing = _existing_columns(conn, users)
            for name, ddl in _LEGACY_USER_COLUMNS:
                if name not in existing:
                    conn.execute(sa.text(
                        f"ALTER TABLE {users} ADD COLUMN {name} {ddl}"))
            index_name = f"ix_{users}_group_id"
            existing_indexes = {
                i["name"] for i in sa.inspect(conn).get_indexes(users)}
            if index_name not in existing_indexes:
                conn.execute(sa.text(
                    f"CREATE INDEX {index_name} ON {users} (group_id)"))

            plans = _t("next_plans")
            existing = _existing_columns(conn, plans)
            for name, ddl in _LEGACY_NEXT_PLAN_COLUMNS:
                if name not in existing:
                    if mysql:
                        ddl = _LEGACY_MYSQL_FIX.get(name, ddl)
                    conn.execute(sa.text(
                        f"ALTER TABLE {plans} ADD COLUMN {name} {ddl}"))

            # Label tables (§2.7): created from the ORM definitions so
            # the marker-aware table names match the runtime exactly.
            from app.db.models import LabelGroup, UserTag

            existing_tables = set(sa.inspect(conn).get_table_names())
            for model in (LabelGroup, UserTag):
                if model.__tablename__ not in existing_tables:
                    model.__table__.create(conn)
    finally:
        engine.dispose()


def upgrade() -> None:
    conn = op.get_bind()
    existing = _existing_columns(conn, "users")
    if "credential_key" not in existing:
        op.add_column("users", sa.Column(
            "credential_key", sa.String(64), nullable=True))
    _legacy_upgrade()


def downgrade() -> None:
    conn = op.get_bind()
    existing = _existing_columns(conn, "users")
    if "credential_key" in existing:
        op.drop_column("users", "credential_key")
    # Legacy columns/tables are intentionally left in place on downgrade
    # (the 0004/0026 contract: derived configuration, harmless when unread).
