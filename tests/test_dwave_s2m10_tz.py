"""Bug hunt §2 M10: `datetime.utcnow().timestamp()` interprets the
naive UTC wall time as LOCAL time, so on any host whose TZ is not UTC
every epoch derived from it shifts by the TZ offset — users expire
hours early/late and on-hold plans start at the wrong instant. The
panel's own container defaults to UTC, which is how it survived.

These tests run under TZ=Asia/Tehran (UTC+03:30): pre-fix the derived
epochs are off by 3.5 hours.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgm10-"))
_DB_URL = "sqlite:" + "//" + "/" + str(_TMP / "legacy.db")
_PF_URL = "sqlite:" + "//" + "/" + str(_TMP / "platform.db")
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", _DB_URL)
os.environ.setdefault("ZAGROS_DATABASE_URL", _PF_URL)
os.environ.setdefault("ZAGROS_SECRET_KEY", "m10-test-key-0123456789abcdef")

import app as _app_warm  # noqa: E402

_app_warm.app  # noqa: B018

from app.db import GetDB, crud  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.models.user import UserCreate, UserModify, UserStatus  # noqa: E402

Base.metadata.create_all(engine)


@pytest.fixture(autouse=True)
def _tehran_tz():
    old = os.environ.get("TZ")
    os.environ["TZ"] = "Asia/Tehran"
    time.tzset()
    yield
    if old is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = old
    time.tzset()


def _mk_user(db, name):
    return crud.create_user(
        db, UserCreate(username=name, proxies={"vless": {}}, data_limit=0),
        admin=None)


def test_start_user_expire_uses_true_epoch():
    with GetDB() as db:
        user = _mk_user(db, "m10hold")
        user.status = UserStatus.on_hold
        user.on_hold_expire_duration = 3600
        db.commit()
        before = int(time.time())
        crud.start_user_expire(db, user)
        after = int(time.time())
        db.refresh(user)
        assert before + 3600 - 60 <= user.expire <= after + 3600 + 60, (
            f"expire {user.expire} not within a minute of true epoch + 1h "
            f"[{before + 3600}, {after + 3600}] — TZ-shifted")


def test_update_user_expire_branch_uses_true_epoch():
    with GetDB() as db:
        user = _mk_user(db, "m10edit")
        user.status = UserStatus.expired
        db.commit()
        # an expiry 10 minutes in the FUTURE (true epoch) must revive
        # the user; pre-fix the branch compared against a now shifted
        # -3:30h and still agreed here — so also check the mirror: an
        # expiry 10 minutes in the PAST must keep them expired (the
        # shifted comparison wrongly revives: utcnow-as-local is BEHIND
        # true epoch, making a past expiry look future).
        crud.update_user(db, user, UserModify(expire=int(time.time()) - 600))
        db.refresh(user)
        assert user.status == UserStatus.expired, user.status


def test_review_loop_derives_now_from_aware_utc():
    source = (ROOT / "app/jobs/review_users.py").read_text()
    assert "now_ts = now.timestamp()" not in source or \
        "datetime.now(timezone.utc)" in source
    assert "datetime.utcnow().timestamp()" not in (ROOT / "app/db/crud.py").read_text()
