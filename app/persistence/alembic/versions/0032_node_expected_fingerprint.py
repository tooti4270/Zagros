"""Operator-confirmed node certificate pin (bug hunt §1 H2).

Revision ID: 0032_node_expected_fingerprint
Revises: 0031_clients_rebecca

Adds ``nodes.expected_certificate_fingerprint``: the fingerprint an
operator confirmed through the manual pair flow. Automatic reconnect
may only re-register a node whose served certificate matches this pin;
a fingerprint the node merely asserts about itself is never trusted.
Existence-guarded like the rest of the chain (fresh installs build the
column from create_all metadata).
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0032_node_expected_fingerprint"
down_revision = "0031_clients_rebecca"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {c["name"] for c in inspector.get_columns("nodes")}
    if "expected_certificate_fingerprint" not in columns:
        op.add_column(
            "nodes",
            sa.Column("expected_certificate_fingerprint", sa.String(128), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {c["name"] for c in inspector.get_columns("nodes")}
    if "expected_certificate_fingerprint" in columns:
        op.drop_column("nodes", "expected_certificate_fingerprint")
