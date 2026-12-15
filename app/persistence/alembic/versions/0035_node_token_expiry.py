"""Bounded lifetime for panel-minted node registration tokens.

Revision ID: 0035_node_token_expiry
Revises: 0034_username_case_insensitive

Adds ``nodes.registration_token_expires_at``: the deadline of the
one-time registration token the panel minted for a node. Nova-style
onboarding pairs a node automatically while its panel-minted token is
live; once the deadline passes the token authorises nothing and the
operator regenerates the installer command. Rows created before this
migration carry no deadline and are therefore never auto-paired — the
manual fingerprint flow remains their only path (bug hunt §1 H2).
Existence-guarded like the rest of the chain (fresh installs build the
column from create_all metadata).
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

from app.persistence.base import UtcDateTime

revision = "0035_node_token_expiry"
down_revision = "0034_username_case_insensitive"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {c["name"] for c in inspector.get_columns("nodes")}
    if "registration_token_expires_at" not in columns:
        op.add_column(
            "nodes",
            sa.Column("registration_token_expires_at", UtcDateTime(), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {c["name"] for c in inspector.get_columns("nodes")}
    if "registration_token_expires_at" in columns:
        op.drop_column("nodes", "registration_token_expires_at")
