"""Rebecca-parity item 6 — small live bugs + translations.

Pins, one per audit §10/minor item:
* usage reset must not reactivate an ON_HOLD (or deleted) user;
* online presence window is ~30 s everywhere (was 90 s);
* dashboard deep links (/dashboard/users) redirect to the hash route
  instead of 404ing, asset misses stay 404, traversal fails closed;
* user API links[] comes from the subscription link builder (all
  cores), not the legacy xray-only list that was empty for service
  users;
* Persian translations: no untranslated strings left in Services et
  al. (proper names excepted), terminology is اینباند everywhere
  (ورودی only for incoming traffic), default language is Persian.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def db():
    from app.db.base import Base
    import app.db.models  # noqa: F401 — register legacy models

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _user(db, username, status, **kw):
    from app.db.models import User

    user = User(username=username, proxies=[], status=status,
                used_traffic=kw.pop("used_traffic", 500), **kw)
    db.add(user)
    db.commit()
    return user


# ---------------------------------------------------------------- reset

def test_on_hold_user_stays_on_hold_after_usage_reset(db):
    from app.db import crud
    from app.models.user import UserStatus

    user = _user(db, "held", UserStatus.on_hold,
                 on_hold_expire_duration=86400)
    crud.reset_user_data_usage(db, user)
    assert user.used_traffic == 0, "the reset itself must still happen"
    assert user.status == UserStatus.on_hold, (
        "reset silently started an on-hold user's clock (item 6)")


def test_deleted_user_not_resurrected_by_usage_reset(db):
    from app.db import crud
    from app.models.user import UserStatus

    user = _user(db, "gone2", UserStatus.deleted)
    crud.reset_user_data_usage(db, user)
    assert user.status == UserStatus.deleted


# --------------------------------------------------------------- online

def test_online_window_is_30_seconds():
    from app.utils.online import ONLINE_WINDOW_SECONDS

    assert ONLINE_WINDOW_SECONDS == 30


def test_count_online_users_decays_within_window(db):
    from app.db import crud
    from app.models.user import UserStatus

    now = datetime.utcnow()
    _user(db, "fresh", UserStatus.active,
          online_at=now - timedelta(seconds=10))
    _user(db, "stale45", UserStatus.active,
          online_at=now - timedelta(seconds=45))
    _user(db, "stale120", UserStatus.active,
          online_at=now - timedelta(seconds=120))
    # unique-user count: only the user seen inside the ~30 s window
    assert crud.count_online_users(db) == 1


# ------------------------------------------------------------ deep link

def test_deep_link_redirects_to_hash_route():
    from app.dashboard import deep_link_target

    assert deep_link_target("/dashboard", "users") == "/dashboard/#/users"
    assert deep_link_target("/dashboard", "settings/security") == \
        "/dashboard/#/settings/security"
    assert deep_link_target("/dashboard", "users", "page=2") == \
        "/dashboard/#/users?page=2"
    # asset-looking misses and the statics tree stay honest 404s
    assert deep_link_target("/dashboard", "statics/index-abc.js") is None
    assert deep_link_target("/dashboard", "favicon.ico") is None
    assert deep_link_target("/dashboard", "") is None


def test_resolve_static_file_traversal_fails_closed(tmp_path):
    from app.dashboard import resolve_static_file

    (tmp_path / "index.html").write_text("x")
    (tmp_path / "statics").mkdir()
    (tmp_path / "statics" / "a.js").write_text("y")
    assert resolve_static_file(tmp_path, "index.html") is not None
    assert resolve_static_file(tmp_path, "statics/a.js") is not None
    assert resolve_static_file(tmp_path, "../secret") is None
    assert resolve_static_file(tmp_path, "statics/../../secret") is None
    assert resolve_static_file(tmp_path, "missing.js") is None
    assert resolve_static_file(tmp_path, "") is None


# ---------------------------------------------------------------- links

class _FakePortal:
    async def build_links(self, user_id, *, public_host=None, token=None,
                          bypass_mode_gate=False):
        assert bypass_mode_gate is True
        return ([f"vless://uuid@host:443#u{user_id}",
                 f"hysteria2://pass@host:443#u{user_id}"], [])


class _FakeUsers:
    def get_user_by_username(self, username):
        class Row:
            id = 7
        return Row() if username == "test-user" else None


class _FakeRuntime:
    portal = _FakePortal()
    users = _FakeUsers()


def test_portal_links_come_from_subscription_builder():
    from app.platform.users_api import portal_links

    out = portal_links(["test-user", "ghost"], runtime=_FakeRuntime())
    assert out["test-user"] == ["vless://uuid@host:443#u7",
                               "hysteria2://pass@host:443#u7"]
    assert out["ghost"] == []
    assert portal_links([], runtime=_FakeRuntime()) == {}


def test_user_payload_carries_portal_links(db, monkeypatch):
    from app.models.user import UserStatus
    from app.platform import users_api

    user = _user(db, "test-user", UserStatus.active)
    monkeypatch.setattr(users_api, "_runtime", lambda: _FakeRuntime())
    from app.utils import jwt as jwt_utils
    monkeypatch.setattr(jwt_utils, "get_secret_key", lambda: "test-secret")
    payload = users_api.user_payload(user, detail=True)
    assert payload["links"] == ["vless://uuid@host:443#u7",
                                "hysteria2://pass@host:443#u7"]
    # precomputed batch links (list path) are used as-is
    payload = users_api.user_payload(user, links=["ss://x@h:1#a"])
    assert payload["links"] == ["ss://x@h:1#a"]


# ----------------------------------------------------------------- i18n

# Proper names / protocol identifiers that are identical in Persian by
# design — everything else must actually be translated.
_UNTRANSLATED_ALLOWLIST = {
    "inbounds.preset.vlessReality.name",
    "inbounds.preset.hysteria2.name",
    "inbounds.preset.amneziawg.meta",
    "inbounds.preset.vlessWs.name",
    "inbounds.preset.webproxy.name",
    "ACME / Let's Encrypt",
    "cron (UTC)",
    "ALPN",
    "HSTS",
    "resolver",
    "userDialog.flow.xtls_rprx_vision",
    "userDialog.flow.xtls_rprx_vision_udp443",
}


def _i18n_dicts():
    src = (ROOT / "app/dashboard/src/lib/i18n.ts").read_text()
    en_part, fa_part = src.split("const fa", 1)
    pat = re.compile(r'^\s*"([^"]+)":\s*"((?:[^"\\]|\\.)*)"', re.M)
    return dict(pat.findall(en_part)), dict(pat.findall(fa_part))


def test_no_untranslated_persian_strings():
    en, fa = _i18n_dicts()
    assert set(en) == set(fa), "en/fa key sets drifted"
    untranslated = {k for k in en
                    if fa[k] == en[k] and re.search(r"[A-Za-z]{3}", en[k])}
    assert untranslated <= _UNTRANSLATED_ALLOWLIST, (
        f"untranslated fa strings: {sorted(untranslated - _UNTRANSLATED_ALLOWLIST)}")


def test_inbound_terminology_is_consistent():
    _en, fa = _i18n_dicts()
    offenders = {k: v for k, v in fa.items()
                 if "ورودی" in v and k != "overview.incoming"}
    assert offenders == {}, f"ورودی used for inbound: {offenders}"
    assert fa["nav.inbounds"] == "اینباندها"
    assert fa["inbound"] == "اینباند"


def test_default_language_is_persian():
    ui = (ROOT / "app/dashboard/src/stores/ui.ts").read_text()
    assert 'locale: "fa"' in ui
    assert 'state?.locale ?? "fa"' in ui
    index = (ROOT / "app/dashboard/index.html").read_text()
    assert '|| "fa"' in index
    assert 'lang="fa"' in index and 'dir="rtl"' in index
