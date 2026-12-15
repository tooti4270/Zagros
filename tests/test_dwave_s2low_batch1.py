"""Bug hunt §2 Low batch 1: L2, L5, L6, L7, L8.

L2 — SessionUsageTracker.close re-emitted a restarted generation's
     whole final counter (double-count); a final below the last
     interim value must count as 0 remaining.
L5 — last_traffic_reset_time read usage_logs[-1] of an UNORDERED
     relationship; the relationship is now ordered by reset_at.
L6 — SQLQuotaStore.reset was read-modify-write (a concurrent recorder
     add between load and commit was erased); it is now ONE atomic
     UPDATE statement (proven by statement capture: no SELECT).
L7 — add_notification_reminders had an import-time datetime default.
L8 — autodelete_expired_users crashed on NULL last_status_change,
     killing the whole 6-hourly job; NULL now falls back to created_at.
"""
from __future__ import annotations

import asyncio
import inspect
import os
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zg-low1-"))
os.environ.setdefault("SQLALCHEMY_DATABASE_URL",
                      "sqlite:" + "//" + "/" + str(_TMP / "legacy.db"))
os.environ.setdefault("ZAGROS_DATABASE_URL",
                      "sqlite:" + "//" + "/" + str(_TMP / "platform.db"))
os.environ.setdefault("ZAGROS_SECRET_KEY", "low1-test-key-0123456789abcdef")

import app as _app_warm  # noqa: E402

_app_warm.app  # noqa: B018

from app.cores.stats import SessionUsageTracker  # noqa: E402
from app.db import GetDB, crud  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.db.models import UserUsageResetLogs  # noqa: E402
from app.jobs.review_users import add_notification_reminders  # noqa: E402
from app.models.admin import AdminCreate  # noqa: E402
from app.models.user import UserCreate, UserStatus  # noqa: E402
from app.persistence import create_schema, create_session_factory  # noqa: E402
from app.persistence.repositories import SQLQuotaStore  # noqa: E402

Base.metadata.create_all(engine)

_counter = 0


def _mk_user(db):
    global _counter
    _counter += 1
    admin = crud.create_admin(db, AdminCreate(
        username=f"lowadmin{_counter}", password="<redacted>", is_sudo=False))
    user = crud.create_user(db, UserCreate(
        username=f"lowuser{_counter}", proxies={"vless": {}}, data_limit=0),
        admin=admin)
    return user


# ------------------------------------------------------------------ L2
def test_close_with_restarted_generation_counts_zero_remaining():
    tracker = SessionUsageTracker()
    assert tracker.poll("s1", 1000, 2000) == (1000, 2000)
    # provider restarted: the disconnect final belongs to a NEW
    # counter generation and is BELOW the last interim value
    assert tracker.close("s1", 300, 400) == (0, 0)


def test_close_normal_final_still_counts_the_tail():
    tracker = SessionUsageTracker()
    tracker.poll("s2", 1000, 2000)
    assert tracker.close("s2", 1300, 2600) == (300, 600)


# ------------------------------------------------------------------ L5
def test_last_traffic_reset_time_is_the_newest_row():
    with GetDB() as db:
        user = _mk_user(db)
        uid = user.id
        newer = datetime(2026, 2, 1, 12, 0, 0)
        older = datetime(2026, 1, 1, 12, 0, 0)
        # insert the NEWER row first: unordered loading returns rows
        # in storage order, so [-1] used to be the older row
        db.add(UserUsageResetLogs(user_id=uid, used_traffic_at_reset=10,
                                  reset_at=newer))
        db.add(UserUsageResetLogs(user_id=uid, used_traffic_at_reset=20,
                                  reset_at=older))
        db.commit()
    with GetDB() as db:
        fresh = db.query(type(user)).filter_by(id=uid).one()
        assert fresh.last_traffic_reset_time == newer


# ------------------------------------------------------------------ L6
def test_quota_reset_is_one_atomic_update(tmp_path):
    from sqlalchemy import event

    from app.persistence.models import UserModel

    sf = create_session_factory(
        "sqlite:" + "//" + "/" + str(tmp_path / "quota.db"))
    create_schema(sf)
    with sf() as s:  # user_usage.user_id is an FK — seed the user row
        user = UserModel(username="quota-user")
        s.add(user)
        s.commit()
        uid = user.id
    store = SQLQuotaStore(sf)
    asyncio.run(store.add(uid, 100, 50))

    statements: list[str] = []
    eng = sf.bind if hasattr(sf, "bind") else None
    if eng is None:  # sessionmaker: reach the engine through a session
        with sf() as s:
            eng = s.bind
    event.listen(eng, "before_cursor_execute",
                 lambda conn, cur, stmt, params, ctx, many: statements.append(stmt))
    asyncio.run(store.reset(uid))
    writes = [s for s in statements if "user_usage" in s]
    entry = asyncio.run(store.get(uid))
    assert (entry.uplink_bytes, entry.downlink_bytes) == (0, 0)
    assert any(s.lstrip().upper().startswith("UPDATE") for s in writes), writes
    assert not any(s.lstrip().upper().startswith("SELECT") for s in writes), writes


# ------------------------------------------------------------------ L7
def test_notification_reminder_default_now_is_not_import_time():
    default = inspect.signature(add_notification_reminders).parameters["now"].default
    assert default is None


# ------------------------------------------------------------------ L8
def test_autodelete_survives_null_last_status_change():
    with GetDB() as db:
        user = _mk_user(db)
        user.status = UserStatus.expired
        user.last_status_change = None
        user.auto_delete_in_days = 30  # created just now -> not due
        db.commit()
        result = crud.autodelete_expired_users(db)
        assert result == []
