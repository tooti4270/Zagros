"""optimize/perf P4: incremental user review must not change outcomes.

The review job used to load every active/on-hold user and every admin on
every tick. It now pre-filters in SQL. These tests pin the contract: the
candidate sets are exactly the users/admins the original full scan could
act on (plus provably-inert extras inside the documented margins) — and
genuinely inert rows are actually filtered out, which is the point.
"""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

NOW = datetime(2026, 12, 8, 12, 0, 0)
NOW_TS = NOW.timestamp()


@pytest.fixture()
def db():
    from app.db.base import Base
    import app.db.models  # noqa: F401 — register legacy models
    from app.db.models import Admin, User  # noqa: F401

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _user(db, username, **kw):
    from app.db.models import User

    user = User(username=username, proxies=[], **kw)
    db.add(user)
    db.commit()
    return user


def test_active_candidates_match_full_scan(db):
    from app.jobs.review_users import _active_candidates
    from app.models.user import UserStatus

    day = 86400
    cases = {
        # username: (kwargs, original-scan-would-act?)
        "plain": (dict(), False),
        "limited": (dict(data_limit=1000, used_traffic=1000), True),
        "over": (dict(data_limit=1000, used_traffic=5000), True),
        "remind85": (dict(data_limit=1000, used_traffic=850), True),
        "half": (dict(data_limit=1000, used_traffic=500), False),
        "expired": (dict(expire=int(NOW_TS) - 10), True),
        "expiring2d": (dict(expire=int(NOW_TS) + 2 * day), True),
        "expiring30d": (dict(expire=int(NOW_TS) + 30 * day), False),
        "zero_limit": (dict(data_limit=0, used_traffic=10), False),
        "edge3d12h": (dict(expire=int(NOW_TS) + 3 * day + 12 * 3600), True),
    }
    for name, (kw, _act) in cases.items():
        _user(db, name, status=UserStatus.active, **kw)
    _user(db, "disabled_over", status=UserStatus.disabled,
          data_limit=1, used_traffic=10)

    got = {u.username for u in _active_candidates(db, NOW_TS)}
    expected = {name for name, (_kw, act) in cases.items() if act}
    assert expected <= got, f"candidates missed actionable users: {expected - got}"
    inert = {name for name, (_kw, act) in cases.items() if not act}
    assert got.isdisjoint(inert), f"filter kept inert users: {got & inert}"
    assert "disabled_over" not in got


def test_on_hold_candidates_match_full_scan(db):
    from app.jobs.review_users import _on_hold_candidates
    from app.models.user import UserStatus

    hour = timedelta(hours=1)
    _user(db, "timeout_past", status=UserStatus.on_hold,
          created_at=NOW - 10 * hour, on_hold_timeout=NOW - hour)
    _user(db, "timeout_future", status=UserStatus.on_hold,
          created_at=NOW - 10 * hour, on_hold_timeout=NOW + hour)
    _user(db, "came_online", status=UserStatus.on_hold,
          created_at=NOW - 10 * hour, online_at=NOW - hour)
    _user(db, "online_before_edit", status=UserStatus.on_hold,
          created_at=NOW - 10 * hour, online_at=NOW - 5 * hour,
          edit_at=NOW - hour)
    _user(db, "never_online", status=UserStatus.on_hold,
          created_at=NOW - 10 * hour)

    got = {u.username for u in _on_hold_candidates(db, NOW)}
    assert got == {"timeout_past", "came_online"}


def test_admin_consumption_selection(db, monkeypatch):
    from app.db import crud
    from app.db.models import Admin, User
    from app.jobs import review_users
    from app.models.user import UserStatus

    plain = Admin(username="plain", hashed_password="x", is_sudo=False)
    capped = Admin(username="capped", hashed_password="x", is_sudo=False,
                   traffic_consume_limit=1000)
    flagged_owner = Admin(username="flagged", hashed_password="x", is_sudo=False)
    db.add_all([plain, capped, flagged_owner])
    db.commit()
    _user(db, "flagged_user", status=UserStatus.disabled,
          admin_id=flagged_owner.id, admin_limit_disabled=True)
    _user(db, "plain_user", status=UserStatus.active, admin_id=plain.id)

    seen = []

    def fake_enforce(db_, admin):
        seen.append(admin.username)
        return {"suspended": [], "reactivated": []}

    monkeypatch.setattr(crud, "enforce_admin_consumption", fake_enforce)
    review_users.review_admin_consumption(db)
    assert set(seen) == {"capped", "flagged"}
