"""Bug hunt §2 M9: the consumption-cap revive branch flipped flagged
users straight back to `active` without re-checking anything that
changed while they were suspended — a user whose expiry passed (or
who blew their own data limit, or whom an operator deliberately
disabled after the cap suspension) was resurrected and served traffic
until the next review tick. Revive must recompute the status the
user should have, and an operator's explicit status decision must
supersede the cap flag.

Runs against a throwaway SQLite pair (env pinned BEFORE the legacy
app warms up), with name prefixes unique to this file so it can share
the suite's legacy test DB with tests/adminapi in any order.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgm9-"))
_DB_URL = "sqlite:" + "//" + "/" + str(_TMP / "legacy.db")
_PF_URL = "sqlite:" + "//" + "/" + str(_TMP / "platform.db")
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", _DB_URL)
os.environ.setdefault("ZAGROS_DATABASE_URL", _PF_URL)
os.environ.setdefault("ZAGROS_SECRET_KEY", "m9-test-key-0123456789abcdef")

import app as _app_warm  # noqa: E402

_app_warm.app  # noqa: B018 - force warm-up of the legacy import chain

from app.db import GetDB, crud  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.models.admin import AdminCreate, AdminModify  # noqa: E402
from app.models.user import UserCreate, UserModify, UserStatus  # noqa: E402

Base.metadata.create_all(engine)

_counter = 0


def _mk_admin(db, **over):
    global _counter
    _counter += 1
    payload = dict(username=f"m9admin{_counter}", password="<redacted>",
                   is_sudo=False)
    payload.update(over)
    return crud.create_admin(db, AdminCreate(**payload))


def _mk_user(db, admin, *, used=0):
    global _counter
    _counter += 1
    dbuser = crud.create_user(
        db,
        UserCreate(username=f"m9user{_counter}", proxies={"vless": {}},
                   data_limit=0),
        admin=admin)
    dbuser.used_traffic = used
    db.commit()
    db.refresh(dbuser)
    return dbuser


def _suspend_then_raise_cap(db, admin, user):
    changed = crud.enforce_admin_consumption(db, admin)
    assert user in changed["suspended"], changed
    crud.update_admin(db, admin, AdminModify(
        is_sudo=False, traffic_consume_limit=10 ** 12))


def test_revive_lands_on_expired_not_active():
    with GetDB() as db:
        admin = _mk_admin(db, traffic_consume_limit=100)
        user = _mk_user(db, admin, used=600)
        _suspend_then_raise_cap(db, admin, user)
        # while suspended, the user's own expiry passes
        user.expire = int(time.time()) - 3600
        db.commit()
        changed = crud.enforce_admin_consumption(db, admin)
        db.refresh(user)
        assert user.status == UserStatus.expired, user.status
        assert not user.admin_limit_disabled
        assert user in changed["reactivated"]  # cores still get synced


def test_revive_lands_on_limited_not_active():
    with GetDB() as db:
        admin = _mk_admin(db, traffic_consume_limit=100)
        user = _mk_user(db, admin, used=600)
        _suspend_then_raise_cap(db, admin, user)
        # while suspended, usage passes the user's own data limit
        user.data_limit = 500
        user.used_traffic = 900
        db.commit()
        crud.enforce_admin_consumption(db, admin)
        db.refresh(user)
        assert user.status == UserStatus.limited, user.status


def test_operator_disable_supersedes_cap_flag():
    with GetDB() as db:
        admin = _mk_admin(db, traffic_consume_limit=100)
        user = _mk_user(db, admin, used=600)
        _suspend_then_raise_cap(db, admin, user)
        db.refresh(user)
        assert user.admin_limit_disabled
        # operator explicitly disables the (already cap-suspended) user
        crud.update_user(db, user, UserModify(status=UserStatus.disabled))
        db.refresh(user)
        assert not user.admin_limit_disabled  # flag superseded
        crud.enforce_admin_consumption(db, admin)
        db.refresh(user)
        assert user.status == UserStatus.disabled  # NOT resurrected
