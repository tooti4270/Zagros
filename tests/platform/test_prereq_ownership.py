"""Bug hunt §1 H1 — no cross-admin ownership checks on platform user
endpoints.

The subscription-token, subscription-url, app-credentials, access-mode,
device and per-user statistics handlers under ``/api/zagros`` never
resolved the caller or compared the target user's ``admin_id`` to them.
A reseller with a legitimate ``users: edit`` grant could therefore rotate
another admin's user's portal token (old link dies — DoS — and the new
token is handed to the attacker: full subscription takeover), mint app
credentials for any user, switch any user's access mode, remove any
user's enrolled devices, and read any user's statistics.

The pattern already exists in the codebase (legacy
``get_validated_user``; §1 C1's ``_platform_user_or_404``): a non-sudo
caller may only reach their OWN users; a foreign user answers 404,
exactly like a missing one — no existence leak. These tests pin that
contract for every endpoint the finding names.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402
from fastapi import HTTPException  # noqa: E402

import app.db  # noqa: E402,F401 — DB package first breaks the import cycle
from app.platform import admin_api, routers  # noqa: E402
from app.platform.routers import _current_admin  # noqa: E402

OWNER_ID = 8            # legacy admins.id of the owner
OWNER_PLATFORM_ID = 101  # platform admins.id — deliberately different
# (§1.4.2: the two id spaces diverge in production; comparing them
# directly is the bug. Ownership resolves by username.)
VICTIM = SimpleNamespace(id=42, username="victim",
                         admin_id=OWNER_PLATFORM_ID, device_limit=None)


def _reseller(admin_id=7):
    username = "owner-rep" if admin_id == OWNER_ID else f"admin-{admin_id}"
    return SimpleNamespace(is_sudo=False, id=admin_id,
                           username=username, permissions=None)


def _sudo():
    return SimpleNamespace(is_sudo=True, id=1, username="root",
                           permissions=None)


@pytest.fixture(autouse=True)
def _reset_admin():
    yield
    _current_admin.set(None)


class _Users:
    def __init__(self):
        self.access_mode_calls = []

    def get_user(self, user_id):
        return VICTIM if user_id == VICTIM.id else None

    def get_user_by_username(self, username):
        return VICTIM if username == VICTIM.username else None

    def set_access_mode(self, user_id, mode, default_mode_hint=None):
        self.access_mode_calls.append((user_id, mode))


class _Tokens:
    def __init__(self):
        self.issued = []

    def issue(self, user_id, ttl_seconds=None, token_type=None):
        self.issued.append(user_id)
        return ("tok-abc", None)

    def verify(self, token, expected_type=None):
        return {"jti": "jti-1"}


class _KV:
    def __init__(self):
        self.values = {}

    async def set_value(self, key, value):
        self.values[key] = value

    async def get_value(self, key):
        return self.values.get(key)


class _PortalSettings:
    def __init__(self):
        self.client_auth_mode = None
        self.listener_mode = "normal"

    def normalize(self):
        return self

    def canonical_path(self, token):
        return f"/sub/{token}"

    def public_base_url(self):
        return ""


class _PortalSettingsStore:
    async def get_portal_settings(self):
        return _PortalSettings()


class _ClientApi:
    def __init__(self):
        self.issued_for = []

    async def issue_app_credentials(self, user_id):
        self.issued_for.append(user_id)
        return SimpleNamespace(user_id=user_id)


def _session_factory():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.persistence.models import AdminModel

    engine = create_engine("sqlite://")
    AdminModel.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as s:
        s.add_all([
            AdminModel(id=OWNER_PLATFORM_ID, username="owner-rep",
                       password_hash="x", is_sudo=False),
            AdminModel(id=102, username="admin-7",
                       password_hash="x", is_sudo=False),
            AdminModel(id=103, username="other-rep",
                       password_hash="x", is_sudo=False),
        ])
        s.commit()
    return factory


def _runtime():
    return SimpleNamespace(
        users=_Users(), tokens=_Tokens(), kv=_KV(),
        portal_settings=_PortalSettingsStore(), client_api=_ClientApi(),
        session_factory=_session_factory())


def _assert_404(coro):
    with pytest.raises(HTTPException) as exc:
        asyncio.run(coro)
    assert exc.value.status_code == 404


# --------------------------------------------------------------------- #
# subscription token (by id + by username)
# --------------------------------------------------------------------- #

def test_subscription_token_by_id_cross_admin_blocked():
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(routers.issue_subscription_token(VICTIM.id, runtime=rt))
    assert rt.tokens.issued == [], "a foreign admin rotated the token!"


def test_subscription_token_by_id_owner_works():
    rt = _runtime()
    _current_admin.set(_reseller(OWNER_ID))
    out = asyncio.run(routers.issue_subscription_token(VICTIM.id, runtime=rt))
    assert out["token"] == "tok-abc"
    assert rt.tokens.issued == [VICTIM.id]


def test_subscription_token_by_username_cross_admin_blocked():
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(routers.issue_subscription_token_by_username(
        "victim", runtime=rt))
    assert rt.tokens.issued == []


def test_subscription_url_cross_admin_blocked(monkeypatch):
    monkeypatch.setattr("app.utils.jwt.create_subscription_token",
                        lambda username: "tok")
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(routers.canonical_subscription_url_by_username(
        "victim", runtime=rt))


def test_subscription_url_owner_works(monkeypatch):
    monkeypatch.setattr("app.utils.jwt.create_subscription_token",
                        lambda username: "tok")
    rt = _runtime()
    _current_admin.set(_reseller(OWNER_ID))
    out = asyncio.run(routers.canonical_subscription_url_by_username(
        "victim", runtime=rt))
    assert out["path"] == "/sub/tok"


# --------------------------------------------------------------------- #
# enrolled devices (list / remove / clear)
# --------------------------------------------------------------------- #

def test_devices_list_cross_admin_blocked(monkeypatch):
    called = []
    monkeypatch.setattr("app.platform.device_enrollment.list_devices",
                        lambda runtime, uid: called.append(uid) or [])
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(routers.enrolled_subscription_devices("victim", runtime=rt))
    assert called == []


def test_devices_list_owner_works(monkeypatch):
    monkeypatch.setattr("app.platform.device_enrollment.list_devices",
                        lambda runtime, uid: [{"device_id": 1}])
    rt = _runtime()
    _current_admin.set(_reseller(OWNER_ID))
    out = asyncio.run(routers.enrolled_subscription_devices(
        "victim", runtime=rt))
    assert out["devices"] == [{"device_id": 1}]


def test_device_remove_cross_admin_blocked(monkeypatch):
    called = []
    monkeypatch.setattr("app.platform.device_enrollment.remove_device",
                        lambda runtime, uid, did: called.append(uid) or True)
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(routers.remove_enrolled_subscription_device(
        "victim", 3, runtime=rt))
    _assert_404(routers.clear_enrolled_subscription_devices(
        "victim", runtime=rt))
    assert called == []


# --------------------------------------------------------------------- #
# app credentials + access mode
# --------------------------------------------------------------------- #

def test_app_credentials_cross_admin_blocked():
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(routers.issue_app_credentials(VICTIM.id, runtime=rt))
    assert rt.client_api.issued_for == []


def test_app_credentials_sudo_works():
    rt = _runtime()
    _current_admin.set(_sudo())
    out = asyncio.run(routers.issue_app_credentials(VICTIM.id, runtime=rt))
    assert out.user_id == VICTIM.id


def test_access_mode_cross_admin_blocked():
    rt = _runtime()
    _current_admin.set(_reseller())
    body = routers.AccessModeBody(mode="application")
    _assert_404(routers.set_user_access_mode(VICTIM.id, body, runtime=rt))
    assert rt.users.access_mode_calls == []


def test_access_mode_owner_works():
    rt = _runtime()
    _current_admin.set(_reseller(OWNER_ID))
    body = routers.AccessModeBody(mode="application")
    asyncio.run(routers.set_user_access_mode(VICTIM.id, body, runtime=rt))
    assert rt.users.access_mode_calls == [(VICTIM.id, "application")]


# --------------------------------------------------------------------- #
# per-user statistics (admin_api)
# --------------------------------------------------------------------- #

def test_statistics_overview_cross_admin_blocked(monkeypatch):
    called = []
    monkeypatch.setattr(
        "app.platform.statistics.user_overview",
        lambda runtime, username: called.append(username) or {"user_id": 42})
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(admin_api.statistics_user_overview("victim", runtime=rt))
    assert called == []


def test_statistics_overview_owner_works(monkeypatch):
    monkeypatch.setattr(
        "app.platform.statistics.user_overview",
        lambda runtime, username: {"user_id": 42, "username": username})
    rt = _runtime()
    _current_admin.set(_reseller(OWNER_ID))
    out = asyncio.run(admin_api.statistics_user_overview(
        "victim", runtime=rt))
    assert out["user_id"] == 42


def test_statistics_traffic_cross_admin_blocked(monkeypatch):
    called = []
    monkeypatch.setattr(
        "app.platform.statistics.user_overview",
        lambda runtime, username: called.append(username) or {"user_id": 42})
    rt = _runtime()
    _current_admin.set(_reseller())
    _assert_404(admin_api.statistics_user_traffic("victim", runtime=rt))
    assert called == []


# --------------------------------------------------------------------- #
# sales spec §1.4.2 — the REAL Admin principal must carry its id
# --------------------------------------------------------------------- #
# The mocks above pass SimpleNamespace(id=...), which hid the live bug:
# app.models.admin.Admin had no ``id`` field, so model_validate(dbadmin)
# dropped it and every ownership gate compared user.admin_id against
# None — a real non-sudo admin (reseller / sales-bridge) got 404 for
# their OWN users on devices / subscription-token / app-credentials /
# core-credentials / statistics, while sudo worked. These tests use the
# real model exactly as get_current builds it.

def _real_admin(admin_id, username="owner-rep"):
    from app.models.admin import Admin

    dbadmin = SimpleNamespace(
        id=admin_id, username=username, is_sudo=False, permissions=None,
        telegram_id=None, discord_webhook=None, users_usage=None,
        created_at=None, max_users=None, expire_at=None,
        traffic_alloc_limit=None, traffic_consume_limit=None,
        allowed_template_ids=None, max_user_duration_days=None,
        clamp_user_expiry=None, use_service_limits=None,
        service_limits=None, users_count=None, users_lifetime_usage=None,
        users_allocated_traffic=None)
    return Admin.model_validate(dbadmin)


def test_real_admin_model_carries_legacy_id():
    admin = _real_admin(OWNER_ID)
    assert admin.id == OWNER_ID
    assert admin.is_sudo is False


def test_real_non_sudo_owner_reaches_own_user_paths():
    rt = _runtime()
    _current_admin.set(_real_admin(OWNER_ID))
    # devices list + app-credentials + subscription token (bridge paths)
    out = asyncio.run(routers.issue_app_credentials(VICTIM.id, runtime=rt))
    assert out.user_id == VICTIM.id
    out = asyncio.run(routers.issue_subscription_token(VICTIM.id, runtime=rt))
    assert out["token"] == "tok-abc"
    # core-credentials / statistics gate (admin_api)
    assert admin_api._platform_user_or_404(rt, "victim") is VICTIM


def test_real_non_sudo_foreign_admin_still_blocked():
    rt = _runtime()
    _current_admin.set(_real_admin(OWNER_ID + 1, username="other-rep"))
    _assert_404(routers.issue_app_credentials(VICTIM.id, runtime=rt))
    assert rt.client_api.issued_for == []
    with pytest.raises(HTTPException) as exc:
        admin_api._platform_user_or_404(rt, "victim")
    assert exc.value.status_code == 404


def test_null_platform_owner_backfills_from_legacy(monkeypatch):
    """Rows synced before the platform mirror existed carry admin_id
    NULL (live: every sales-bridge user). The legacy owner reaching
    their own user must be allowed and the mirror value backfilled;
    a foreign admin stays blocked."""
    import contextlib

    import app.db
    from app.platform import provisioning
    from app.persistence.models import UserModel

    rt = _runtime()
    UserModel.__table__.create(rt.session_factory().bind, checkfirst=True)
    orphan = SimpleNamespace(id=43, username="orphan", admin_id=None)
    legacy_user = SimpleNamespace(
        username="orphan",
        admin=SimpleNamespace(username="owner-rep"))
    monkeypatch.setattr(app.db, "GetDB",
                        lambda: contextlib.nullcontext(object()))
    monkeypatch.setattr(app.db.crud, "get_user",
                        lambda db, username: legacy_user)
    owner = _real_admin(OWNER_ID)
    assert provisioning.caller_owns_platform_user(rt, owner, orphan) is True
    assert orphan.admin_id == OWNER_PLATFORM_ID
    foreign = _real_admin(OWNER_ID + 1, username="other-rep")
    orphan2 = SimpleNamespace(id=44, username="orphan", admin_id=None)
    assert provisioning.caller_owns_platform_user(
        rt, foreign, orphan2) is False


def test_platform_admin_mirror_created_on_first_use(monkeypatch):
    """A legacy admin with no platform mirror (sales-bridge) gets one
    on the first ownership call, keyed by username."""
    import contextlib

    import app.db
    from app.platform import provisioning

    rt = _runtime()
    legacy_admin = SimpleNamespace(
        username="sales-bridge", hashed_password="hash",
        is_sudo=False, telegram_id=None)
    monkeypatch.setattr(app.db, "GetDB",
                        lambda: contextlib.nullcontext(object()))
    monkeypatch.setattr(app.db.crud, "get_admin",
                        lambda db, username=None: legacy_admin)
    first = provisioning.platform_admin_id_for_username(rt, "sales-bridge")
    second = provisioning.platform_admin_id_for_username(rt, "sales-bridge")
    assert first is not None and first == second
