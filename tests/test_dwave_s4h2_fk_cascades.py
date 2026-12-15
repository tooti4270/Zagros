"""Bug hunt §4 H2: the legacy layer never enforced foreign keys on
SQLite (no PRAGMA foreign_keys=ON) and key relationships had no
cascade — deleting a user/admin orphaned usage rows on SQLite and
hard-failed with IntegrityError on PostgreSQL/MySQL.
"""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker


@pytest.fixture()
def db():
    from app.db.base import Base, _register_sqlite_pragmas
    import app.db.models  # noqa: F401

    engine = create_engine("sqlite://")
    _register_sqlite_pragmas(engine)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _admin_with_user(db):
    from app.db.models import Admin, User

    admin = Admin(username="owner1", hashed_password="x")
    db.add(admin)
    db.commit()
    user = User(username="customer1", proxies=[], admin_id=admin.id)
    db.add(user)
    db.commit()
    return admin, user


def test_sqlite_connections_enforce_foreign_keys(db):
    row = db.execute(text("PRAGMA foreign_keys")).scalar()
    assert row == 1


def test_user_delete_leaves_no_orphan_reset_logs(db):
    from app.db.models import UserUsageResetLogs

    _admin, user = _admin_with_user(db)
    db.add(UserUsageResetLogs(user_id=user.id, used_traffic_at_reset=10))
    db.commit()

    db.delete(user)
    db.commit()
    assert db.query(UserUsageResetLogs).count() == 0


def test_bulk_user_delete_cascades_via_fk(db):
    """Bulk deletes bypass ORM cascades — the FK itself must cascade."""
    from app.db.models import User, UserUsageResetLogs

    _admin, user = _admin_with_user(db)
    db.add(UserUsageResetLogs(user_id=user.id, used_traffic_at_reset=10))
    db.commit()

    db.query(User).filter(User.id == user.id).delete()
    db.commit()
    assert db.query(UserUsageResetLogs).count() == 0


def test_admin_delete_cascades_logs_and_detaches_users(db):
    from app.db.models import AdminUsageLogs, User

    admin, user = _admin_with_user(db)
    db.add(AdminUsageLogs(admin_id=admin.id, used_traffic_at_reset=5))
    db.commit()

    db.delete(admin)
    db.commit()
    assert db.query(AdminUsageLogs).count() == 0
    survivor = db.query(User).filter(User.id == user.id).one()
    assert survivor.admin_id is None  # detached, not deleted, not dangling
