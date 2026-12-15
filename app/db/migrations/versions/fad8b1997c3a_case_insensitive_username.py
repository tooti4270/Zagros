"""case insensitive username

Revision ID: fad8b1997c3a
Revises: 5b84d88804a1
Create Date: 2023-03-17 22:46:32.833004

"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.sql import select, update

# revision identifiers, used by Alembic.
revision = 'fad8b1997c3a'
down_revision = '5b84d88804a1'
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()

    if bind.engine.name == 'mysql':
        # MySQL is case-insensitive by default, no action needed
        pass

    elif bind.engine.name == 'sqlite':
        # Drop the existing index
        op.drop_index('ix_users_username', table_name='users')

        # Define the 'users' table for SQLAlchemy Core operations
        users_table = sa.Table(
            'users',
            sa.MetaData(),
            sa.Column('id', sa.Integer, primary_key=True),
            sa.Column('username', sa.String(34, collation='NOCASE'))
        )

        # Identify and resolve duplicate usernames with a case-insensitive check
        connection = op.get_bind()

        # §4 M5: ONE bounded pass. Keep the lowest-id row of each
        # case-insensitive group untouched (its subscription links
        # survive) and rename only the extra rows, suffixing with the
        # row id — unique by construction. The old while loop renamed
        # EVERY row of a group to the same new name and re-scanned:
        # exact-case duplicates never converged (an infinite loop —
        # SQLite does not enforce the 34-char length), and the
        # surviving original was renamed too.
        rows = connection.execute(
            select(users_table.c.id, users_table.c.username)
            .order_by(users_table.c.id)
        ).fetchall()
        seen: set[str] = set()
        for row_id, username in rows:
            key = str(username).lower()
            if key not in seen:
                seen.add(key)
                continue
            suffix = f"_{row_id}"
            base = str(username)[:34 - len(suffix)]
            connection.execute(
                update(users_table)
                .where(users_table.c.id == row_id)
                .values(username=f"{base}{suffix}")
            )

        # Alter column to enforce case-insensitivity
        with op.batch_alter_table('users') as batch_op:
            batch_op.alter_column('username', type_=sa.String(length=34, collation='NOCASE'))

        # Recreate the unique index
        op.create_index(op.f('ix_users_username'), 'users', ['username'], unique=True)


def downgrade() -> None:
    bind = op.get_bind()

    if bind.engine.name == 'mysql':
        pass  # MySQL remains unchanged

    elif bind.engine.name == 'sqlite':
        # Revert the column alteration
        with op.batch_alter_table('users') as batch_op:
            batch_op.alter_column('username', type_=sa.String(length=34))

        # Drop and recreate the index without case-insensitivity
        op.drop_index('ix_users_username', table_name='users')
        op.create_index(op.f('ix_users_username'), 'users', ['username'], unique=True)
