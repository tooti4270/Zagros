"""Host rotation columns (Rebecca parity item 7).

Revision ID: 0037_host_rotation
Revises: 0036_admin_totp_api_keys

Adds address/sni/host selection mode+TTL to the legacy ``hosts`` table.
Guarded/idempotent: fresh installs may already carry the columns via
create_all metadata; installs without the legacy table skip cleanly.
Old images ignore the extra columns, so rollback is a tag flip.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0037_host_rotation"
down_revision = "0036_admin_totp_api_keys"
branch_labels = None
depends_on = None

_COLUMNS = [
    ("address_selection_mode", sa.String(16)),
    ("address_selection_ttl", sa.Integer()),
    ("sni_selection_mode", sa.String(16)),
    ("sni_selection_ttl", sa.Integer()),
    ("host_selection_mode", sa.String(16)),
    ("host_selection_ttl", sa.Integer()),
]


def _apply(bind) -> None:
    inspector = sa.inspect(bind)
    if "hosts" not in inspector.get_table_names():
        return
    existing = {c["name"] for c in inspector.get_columns("hosts")}
    for name, type_ in _COLUMNS:
        if name not in existing:
            with op.batch_alter_table("hosts") as batch:
                batch.add_column(sa.Column(name, type_, nullable=True))


def upgrade() -> None:
    _apply(op.get_bind())
    try:
        from sqlalchemy import create_engine

        from app.persistence.alembic._legacy import legacy_url

        engine = create_engine(legacy_url())
        try:
            with engine.begin() as conn:
                inspector = sa.inspect(conn)
                if "hosts" in inspector.get_table_names():
                    existing = {c["name"]
                                for c in inspector.get_columns("hosts")}
                    for name, type_ in _COLUMNS:
                        if name not in existing:
                            conn.execute(sa.text(
                                f'ALTER TABLE hosts ADD COLUMN {name} '
                                f'{"INTEGER" if isinstance(type_, sa.Integer) else "VARCHAR(16)"}'))
        finally:
            engine.dispose()
    except Exception:  # noqa: BLE001 — legacy table may share the main bind
        pass


def downgrade() -> None:
    pass  # additive columns; old code ignores them
