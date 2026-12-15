"""CRITICAL C1 (bug hunt §1) — permission-matrix fail-open on
``/user/{username}/core-credentials*``.

The singular ``/user/`` prefix was missing from ``_PATH_SECTIONS``, so the
``/api/zagros`` guard classified these routes as unmapped and let ANY
authenticated admin through — including a reseller whose permission
document hides every section — to read any user's WireGuard private keys /
passwords / UUIDs and to rotate their credentials. The handlers also never
checked that the target user belongs to the caller.

These tests pin: (a) the three routes classify to the ``users`` section,
(b) the guard denies an all-hidden admin and fails closed on unmapped
paths, (c) every route on the router is mapped, (d) the handlers refuse
cross-admin access while owner and sudo keep working.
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

from app import admin_permissions as perms  # noqa: E402
from app.platform import admin_api  # noqa: E402
from app.platform.routers import _SUDO_DEPS, _current_admin  # noqa: E402

_ALL_HIDDEN = {"v": 1,
               "sections": {s: "hidden" for s in perms.SECTIONS},
               "inbounds": None}

_CRED_PATHS = [
    ("GET", "/api/zagros/user/victim/core-credentials", "view"),
    ("POST", "/api/zagros/user/victim/core-credentials/rotate", "edit"),
    ("POST", "/api/zagros/user/victim/core-credentials/ad-tag", "edit"),
]


def _guard():
    return _SUDO_DEPS[0].dependency


def _request(path: str, method: str):
    return SimpleNamespace(url=SimpleNamespace(path=path), method=method)


def _reseller(**kw):
    base = dict(is_sudo=False, id=7, username="reseller-1",
                permissions=_ALL_HIDDEN)
    base.update(kw)
    return SimpleNamespace(**base)


# --------------------------------------------------------------------- #
# classification + guard
# --------------------------------------------------------------------- #

@pytest.mark.parametrize("method,path,need", _CRED_PATHS)
def test_core_credentials_paths_classify_to_users(method, path, need):
    section, required = perms.classify_request(path, method)
    assert section == "users", f"{method} {path} classified as {section!r}"
    assert required == need


@pytest.mark.parametrize("method,path,need", _CRED_PATHS)
def test_guard_denies_all_hidden_admin(method, path, need):
    guard = _guard()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(guard(request=_request(path, method),
                          admin=_reseller()))
    assert exc.value.status_code == 403


def test_guard_denies_view_only_admin_on_rotate():
    doc = {"v": 1, "sections": {"users": "view"}, "inbounds": None}
    guard = _guard()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(guard(
            request=_request(
                "/api/zagros/user/victim/core-credentials/rotate", "POST"),
            admin=_reseller(permissions=doc)))
    assert exc.value.status_code == 403


def test_guard_fails_closed_on_unmapped_path():
    guard = _guard()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(guard(
            request=_request("/api/zagros/no-such-section/thing", "GET"),
            admin=_reseller()))
    assert exc.value.status_code == 403


def test_guard_still_allows_mapped_users_view():
    doc = {"v": 1, "sections": {"users": "view"}, "inbounds": None}
    admin = _reseller(permissions=doc)
    out = asyncio.run(_guard()(
        request=_request("/api/zagros/user/mine/core-credentials", "GET"),
        admin=admin))
    assert out is admin


def test_every_admin_route_is_mapped():
    from app.platform.routers import zagros_admin_router
    unmapped = []
    for route in zagros_admin_router.routes:
        methods = getattr(route, "methods", None)
        if not methods:
            continue
        for method in methods:
            if method in ("HEAD", "OPTIONS"):
                continue
            section, _ = perms.classify_request(route.path, method)
            if section is None:
                unmapped.append(f"{method} {route.path}")
    assert unmapped == [], f"unmapped routes fail open: {unmapped}"


# --------------------------------------------------------------------- #
# handler ownership
# --------------------------------------------------------------------- #

class _Users:
    def __init__(self, user):
        self._user = user

    def get_user_by_username(self, username):
        return self._user if username == self._user.username else None

    def accounts_of(self, user_id):
        return [{"core_id": "wireguard", "account_id": "wg-1",
                 "protocol": "wireguard", "enabled": True,
                 "settings": {"private_key": "SECRET-PRIVATE-KEY",
                              "public_key": "pub"}}]


def _runtime_for(owner_admin_id):
    # §1.4.2: user.admin_id is a PLATFORM admin id; the caller's legacy
    # id differs. Ownership resolves by username (reseller-1 -> 108).
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.persistence.models import AdminModel

    engine = create_engine("sqlite://")
    AdminModel.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as s:
        s.add_all([
            AdminModel(id=108, username="reseller-1",
                       password_hash="x", is_sudo=False),
            AdminModel(id=109, username="reseller-2",
                       password_hash="x", is_sudo=False),
        ])
        s.commit()
    user = SimpleNamespace(id=42, username="victim", admin_id=108)
    return SimpleNamespace(users=_Users(user), session_factory=factory)


def test_core_credentials_cross_admin_blocked():
    _current_admin.set(_reseller(id=7, username="reseller-2"))
    try:
        with pytest.raises(HTTPException) as exc:
            asyncio.run(admin_api.user_core_credentials(
                "victim", runtime=_runtime_for(owner_admin_id=8)))
        assert exc.value.status_code == 404
    finally:
        _current_admin.set(None)


def test_core_credentials_owner_still_works():
    _current_admin.set(_reseller(id=8))
    try:
        out = asyncio.run(admin_api.user_core_credentials(
            "victim", runtime=_runtime_for(owner_admin_id=8)))
    finally:
        _current_admin.set(None)
    assert out["accounts"][0]["credentials"]["private_key"] == \
        "SECRET-PRIVATE-KEY"


def test_core_credentials_sudo_still_works():
    _current_admin.set(SimpleNamespace(is_sudo=True, id=1,
                                       username="root", permissions=None))
    try:
        out = asyncio.run(admin_api.user_core_credentials(
            "victim", runtime=_runtime_for(owner_admin_id=8)))
    finally:
        _current_admin.set(None)
    assert out["accounts"][0]["credentials"]["private_key"] == \
        "SECRET-PRIVATE-KEY"
