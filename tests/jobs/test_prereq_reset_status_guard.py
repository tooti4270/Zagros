"""Bug hunt §2 H4 — usage reset silently reactivates DISABLED users.

``reset_user_data_usage`` guards the status rewrite with
``dbuser.status not in (UserStatus.expired or UserStatus.disabled)``.
``A or B`` evaluates to ``A``, so the tuple is effectively
``(UserStatus.expired,)`` and a *disabled* user passes the guard and is
flipped back to ``active`` — the reset endpoint then re-adds them to Xray.
An operator's deliberate disable (abuse, admin consumption cap) is undone
by anyone hitting "reset usage".

Pins: disabled and expired users keep their status across a usage reset;
limited/active users still reactivate exactly as before.
"""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


@pytest.fixture()
def db():
    from app.db.base import Base
    import app.db.models  # noqa: F401 — register legacy models

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _user(db, username, status, used_traffic=500):
    from app.db.models import User

    user = User(username=username, proxies=[], status=status,
                used_traffic=used_traffic)
    db.add(user)
    db.commit()
    return user


def test_disabled_user_stays_disabled_after_usage_reset(db):
    from app.db import crud
    from app.models.user import UserStatus

    user = _user(db, "abuser", UserStatus.disabled)
    crud.reset_user_data_usage(db, user)
    assert user.used_traffic == 0, "the reset itself must still happen"
    assert user.status == UserStatus.disabled, (
        "reset silently un-disabled the user (bug hunt §2 H4)")


def test_expired_user_stays_expired_after_usage_reset(db):
    from app.db import crud
    from app.models.user import UserStatus

    user = _user(db, "gone", UserStatus.expired)
    crud.reset_user_data_usage(db, user)
    assert user.status == UserStatus.expired


def test_limited_user_still_reactivates_after_usage_reset(db):
    """Control: the guard exists to reactivate limited users — keep that."""
    from app.db import crud
    from app.models.user import UserStatus

    user = _user(db, "capped", UserStatus.limited)
    crud.reset_user_data_usage(db, user)
    assert user.status == UserStatus.active


def test_active_user_stays_active_after_usage_reset(db):
    from app.db import crud
    from app.models.user import UserStatus

    user = _user(db, "plain", UserStatus.active)
    crud.reset_user_data_usage(db, user)
    assert user.status == UserStatus.active
