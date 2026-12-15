"""Bug hunt §2 H3: admin consumption-cap suspend/revive only restarted
the legacy Xray core. The platform projection was never re-synced, so a
suspended reseller's users kept working on every platform core and node
(and a revived reseller's users stayed dead there). Both enforcement
call sites — the review job and the admin-modify endpoint — must bridge
every transitioned user through provisioning.sync_user.
"""
from __future__ import annotations

import asyncio
import types

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


@pytest.fixture()
def db():
    from app.db.base import Base
    import app.db.models  # noqa: F401

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


@pytest.fixture()
def rig(db, monkeypatch):
    """Admin over the cap + a fake platform runtime recording sync_user."""
    from app.db.models import Admin, User
    from app.models.user import UserStatus

    admin = Admin(username="reseller1", hashed_password="x",
                  traffic_consume_limit=1000)
    db.add(admin)
    db.commit()
    user = User(username="victim1", proxies=[], status=UserStatus.active,
                used_traffic=1500, admin_id=admin.id)
    db.add(user)
    db.commit()

    calls: list[str] = []

    async def fake_sync(runtime, dbuser, grants=None):
        calls.append(dbuser.username)
        return 1

    from app.platform import provisioning, services
    from app.utils import job_loop

    monkeypatch.setattr(provisioning, "sync_user", fake_sync)
    monkeypatch.setattr(job_loop, "run",
                        lambda coro: asyncio.new_event_loop().run_until_complete(coro))
    # Patch the runtime lookup rather than app.state itself: other test
    # modules warm a real runtime into app.state at import time, and
    # disturbing it breaks them.
    monkeypatch.setattr(services, "platform_runtime",
                        lambda: types.SimpleNamespace())

    from app.jobs import review_users
    monkeypatch.setattr(review_users.xray.config, "include_db_users", lambda: {})
    monkeypatch.setattr(review_users.xray.core, "restart", lambda cfg: None)
    return admin, user, calls


def test_review_job_bridges_suspension_to_platform(db, rig):
    from app.jobs.review_users import review_admin_consumption
    from app.models.user import UserStatus

    admin, user, calls = rig
    review_admin_consumption(db)
    db.refresh(user)
    assert user.status == UserStatus.disabled
    assert calls == ["victim1"], "suspension never reached the platform cores"


def test_review_job_bridges_revival_to_platform(db, rig):
    from app.db import crud
    from app.jobs.review_users import review_admin_consumption
    from app.models.user import UserStatus

    admin, user, calls = rig
    review_admin_consumption(db)
    assert calls == ["victim1"]
    calls.clear()

    admin.traffic_consume_limit = 10 ** 9  # cap raised: back under
    db.commit()
    review_admin_consumption(db)
    db.refresh(user)
    assert user.status == UserStatus.active
    assert calls == ["victim1"], "revival never reached the platform cores"


def test_admin_modify_sync_bridges_to_platform(db, rig, monkeypatch):
    from app.routers import admin as admin_router

    admin, user, calls = rig
    monkeypatch.setattr(admin_router.xray.config, "include_db_users", lambda: {})
    monkeypatch.setattr(admin_router.xray.core, "restart", lambda cfg: None)

    admin_router._sync_core_after_limit_change(
        {"suspended": [user], "reactivated": []})
    assert calls == ["victim1"], "endpoint suspend never reached the platform cores"
