"""Bug hunt §4 M1: Telegram bot authorization.

- /usage had NO filter at all: anyone could enumerate any user's
  status/quota/expiry by messaging the bot.
- IsAdminFilter checked message.chat.id for messages, so every
  member of a listed GROUP chat passed as admin.
- Admins were resolved only from the static TELEGRAM_ADMIN_ID env
  list — the panel's Admin.telegram_id was never consulted, so a
  removed admin kept bot access and a reseller admin never got it.
- register_next_step_handler continuations bypass filters entirely;
  admin.py now wraps every registration with an admin re-check
  (covered by a source-level assertion below).
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgm1-"))
os.environ.setdefault(
    "SQLALCHEMY_DATABASE_URL", "sqlite:" + "//" + "/" + str(_TMP / "legacy.db"))
os.environ.setdefault(
    "ZAGROS_DATABASE_URL", "sqlite:" + "//" + "/" + str(_TMP / "platform.db"))
os.environ.setdefault("ZAGROS_SECRET_KEY", "m1-test-key-0123456789abcdef")
os.environ.setdefault("TELEGRAM_API_TOKEN", "123456:dwave-m1-dummy-token")

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

from app.db import GetDB, crud  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.db.models import JWT  # noqa: E402
from app.models.admin import AdminCreate  # noqa: E402
from app.telegram.utils import custom_filters  # noqa: E402

Base.metadata.create_all(engine)

DB_ADMIN_TG = 424242
with GetDB() as _db:
    if _db.query(JWT).first() is None:
        _db.add(JWT(id=1, secret_key="ab" * 32))
        _db.commit()
    if crud.get_admin(_db, "m1botadmin") is None:
        crud.create_admin(_db, AdminCreate(
            username="m1botadmin", password="BotAdminPw123",
            is_sudo=False, telegram_id=DB_ADMIN_TG))


def _msg(from_id, chat_id):
    return SimpleNamespace(
        from_user=SimpleNamespace(id=from_id),
        chat=SimpleNamespace(id=chat_id))


def test_env_admin_passes_by_sender_id(monkeypatch):
    monkeypatch.setattr(custom_filters, "TELEGRAM_ADMIN_ID", [111])
    filt = custom_filters.IsAdminFilter()
    assert filt.check(_msg(111, 999), None) is True


def test_group_member_does_not_pass_via_chat_id(monkeypatch):
    monkeypatch.setattr(custom_filters, "TELEGRAM_ADMIN_ID", [111])
    filt = custom_filters.IsAdminFilter()
    # group chat 111 is listed; the SENDER (222) is not an admin
    assert filt.check(_msg(222, 111), None) is False


def test_db_admin_resolved_by_telegram_id(monkeypatch):
    monkeypatch.setattr(custom_filters, "TELEGRAM_ADMIN_ID", [])
    filt = custom_filters.IsAdminFilter()
    assert filt.check(_msg(DB_ADMIN_TG, DB_ADMIN_TG), None) is True


def test_stranger_rejected(monkeypatch):
    monkeypatch.setattr(custom_filters, "TELEGRAM_ADMIN_ID", [111])
    filt = custom_filters.IsAdminFilter()
    assert filt.check(_msg(987654, 987654), None) is False


def test_usage_handler_is_admin_gated(monkeypatch):
    import importlib.util

    import app.telegram as telegram_pkg

    # Order-independent: in a full-suite run app.telegram is imported
    # earlier (without a token, so its global bot is None). The property
    # under test is the DECORATOR the handler module registers with, so
    # record registrations on a stub bot instead of the global one.
    recorded = []

    class _StubBot:
        def add_custom_filter(self, _filter):
            pass

        def message_handler(self, **filters):
            recorded.append(filters)

            def _decorator(func):
                return func

            return _decorator

    monkeypatch.setattr(telegram_pkg, "bot", _StubBot())
    handler_path = ROOT / "app" / "telegram" / "handlers" / "user.py"
    spec = importlib.util.spec_from_file_location("dwave_user_handler",
                                                  handler_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    usage = [f for f in recorded if "usage" in (f.get("commands") or [])]
    assert usage, "the /usage handler was not registered"
    assert usage[0].get("is_admin") is True, (
        "/usage must be admin-gated (is_admin=True)")


def test_admin_py_next_steps_are_wrapped():
    source = (ROOT / "app" / "telegram" / "handlers" / "admin.py").read_text(
        encoding="utf-8")
    assert "bot.register_next_step_handler(" not in source, (
        "raw register_next_step_handler call sites bypass the admin re-check")
    assert "register_next_step_admin_only(" in source
