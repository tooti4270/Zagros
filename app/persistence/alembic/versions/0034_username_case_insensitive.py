"""Case-insensitive platform username uniqueness (§4 L7).

Revision ID: 0034_username_case_insensitive
Revises: 0033_admin_token_epoch

The legacy store treats usernames case-insensitively (COLLATE
NOCASE); the platform store's plain unique index did not, so
"Admin" and "admin" could coexist here while projecting onto one
legacy user — subscription and quota state split across stores.
Adds the functional unique index on lower(username) (fresh installs
already carry it via create_all metadata). If a live database
already contains case-variant duplicates, the upgrade refuses with
the offending names — an operator must merge them first; silently
picking a winner would destroy one account's state.
"""
from __future__ import annotations

from alembic import op  # noqa: F401
import sqlalchemy as sa

revision = "0034_username_case_insensitive"
down_revision = "0033_admin_token_epoch"
branch_labels = None
depends_on = None

_INDEX = "ux_users_username_lower"


def _index_exists(conn) -> bool:
    # NOTE: SQLAlchemy reflection SKIPS expression-based indexes on
    # SQLite ("unsupported reflection of expression-based index"), so
    # inspect().get_indexes() can never see this index there — ask
    # the catalog directly.
    dialect = conn.dialect.name
    if dialect == "sqlite":
        return conn.execute(sa.text(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name=:n"),
            {"n": _INDEX}).first() is not None
    if dialect == "postgresql":
        return conn.execute(sa.text(
            "SELECT 1 FROM pg_indexes WHERE indexname=:n"),
            {"n": _INDEX}).first() is not None
    if dialect in ("mysql", "mariadb"):
        return conn.execute(sa.text(
            "SELECT 1 FROM information_schema.statistics "
            "WHERE index_name=:n AND table_name='users'"),
            {"n": _INDEX}).first() is not None
    return _INDEX in {ix["name"] for ix in sa.inspect(conn).get_indexes("users")
                      if ix.get("name")}


def upgrade() -> None:
    conn = op.get_bind()
    if _index_exists(conn):
        return
    dupes = conn.execute(sa.text(
        "SELECT lower(username) AS folded, COUNT(*) AS n FROM users "
        "GROUP BY folded HAVING n > 1")).fetchall()
    if dupes:
        names = ", ".join(str(row[0]) for row in dupes)
        raise RuntimeError(
            "cannot enforce case-insensitive usernames: these names "
            f"exist in more than one case variant: {names} — merge "
            "the duplicate accounts first, then re-run the migration")
    if conn.dialect.name == "mysql":
        conn.execute(sa.text(
            f"CREATE UNIQUE INDEX {_INDEX} ON users ((lower(username)))"))
    else:
        op.create_index(_INDEX, "users", [sa.text("lower(username)")],
                        unique=True)


def downgrade() -> None:
    conn = op.get_bind()
    if _index_exists(conn):
        op.drop_index(_INDEX, table_name="users")
