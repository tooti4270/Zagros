"""Admin TOTP two-factor + API keys (Rebecca-parity item 3).

Revision ID: 0036_admin_totp_api_keys
Revises: 0035_node_token_expiry

Three new tables on the LEGACY engine (next to the admins they guard,
so the login path needs no platform runtime):

  * admin_totp              per-admin TOTP state (encrypted secret,
                            salted recovery-code hashes, sudo-required
                            flag) — keyed by username so the env
                            sudoer can enrol too.
  * admin_api_keys          scoped/expirable/revocable keys, hash only.
  * admin_security_settings panel-wide switches (require TOTP for all).

All empty on upgrade and enforcement defaults OFF, so existing admins
sign in exactly as before. Idempotent create (fresh installs get the
tables from create_all metadata).
"""
from __future__ import annotations

from alembic import op  # noqa: F401  (kept for tooling parity)
import sqlalchemy as sa

revision = "0036_admin_totp_api_keys"
down_revision = "0035_node_token_expiry"
branch_labels = None
depends_on = None


def _tables() -> dict:
    return {
        "admin_totp": [
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("username", sa.String(64), nullable=False, unique=True),
            sa.Column("secret_enc", sa.Text, nullable=True),
            sa.Column("pending_secret_enc", sa.Text, nullable=True),
            sa.Column("enabled", sa.Boolean, nullable=False,
                      server_default="0"),
            sa.Column("required", sa.Boolean, nullable=False,
                      server_default="0"),
            sa.Column("recovery_hashes", sa.Text, nullable=True),
            sa.Column("last_counter", sa.BigInteger, nullable=True),
            sa.Column("confirmed_at", sa.DateTime, nullable=True),
            sa.Column("created_at", sa.DateTime, nullable=True),
            sa.Column("updated_at", sa.DateTime, nullable=True),
        ],
        "admin_api_keys": [
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("username", sa.String(64), nullable=False),
            sa.Column("name", sa.String(128), nullable=False,
                      server_default=""),
            sa.Column("key_prefix", sa.String(16), nullable=False,
                      server_default=""),
            sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
            sa.Column("scopes", sa.Text, nullable=False,
                      server_default='["read"]'),
            sa.Column("expires_at", sa.DateTime, nullable=True),
            sa.Column("revoked_at", sa.DateTime, nullable=True),
            sa.Column("last_used_at", sa.DateTime, nullable=True),
            sa.Column("created_at", sa.DateTime, nullable=True),
        ],
        "admin_security_settings": [
            sa.Column("key", sa.String(64), primary_key=True),
            sa.Column("value", sa.Text, nullable=True),
        ],
    }


def _engine():
    from sqlalchemy import create_engine

    from app.persistence.alembic._legacy import legacy_url

    return create_engine(legacy_url())


def upgrade() -> None:
    engine = _engine()
    try:
        existing = set(sa.inspect(engine).get_table_names())
        with engine.begin() as conn:
            for name, columns in _tables().items():
                if name in existing:
                    continue
                sa.Table(name, sa.MetaData(), *columns).create(bind=conn)
                print(f"admin security table created: {name}")
            # Indexes the ORM declares (username lookups).
            for stmt in (
                "CREATE INDEX IF NOT EXISTS ix_admin_totp_username "
                "ON admin_totp (username)",
                "CREATE INDEX IF NOT EXISTS ix_admin_api_keys_username "
                "ON admin_api_keys (username)",
                "CREATE INDEX IF NOT EXISTS ix_admin_api_keys_key_hash "
                "ON admin_api_keys (key_hash)",
            ):
                try:
                    conn.execute(sa.text(stmt))
                except Exception:  # noqa: BLE001 — MySQL lacks IF NOT EXISTS
                    pass
    finally:
        engine.dispose()


def downgrade() -> None:
    engine = _engine()
    try:
        existing = set(sa.inspect(engine).get_table_names())
        with engine.begin() as conn:
            for name in _tables():
                if name in existing:
                    conn.execute(sa.text(f"DROP TABLE {name}"))
    finally:
        engine.dispose()
