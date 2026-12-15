"""Service-only gate (operator decision, 2026-12-10): clients creatable ONLY via
Services, API included. Direct inbound grants rejected for sudo and
non-sudo; existing grandfathered users keep working."""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zggate-"))
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", f"sqlite:///{_TMP}/legacy.db")
os.environ.setdefault("ZAGROS_DATABASE_URL", f"sqlite:///{_TMP}/platform.db")
os.environ.setdefault("ZAGROS_SECRET_KEY", "services-test-key-0123456789")
os.environ.setdefault("ZAGROS_ALEMBIC_INI", str(ROOT / "alembic.ini"))

import subprocess  # noqa: E402

_r = subprocess.run(
    [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"),
     "upgrade", "head"], cwd=ROOT, env=os.environ.copy(),
    capture_output=True, text=True, timeout=300, check=False)
assert _r.returncode == 0, f"alembic upgrade failed:\n{_r.stderr}"

try:
    import sqlalchemy  # noqa: F401
    import pytest
    _HAS = True
except ModuleNotFoundError:  # pragma: no cover
    _HAS = False
    import pytest

import app as _app_warm  # noqa: E402

_app_warm.app  # noqa: B018

from fastapi.testclient import TestClient  # noqa: E402

from app.db import GetDB, crud  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.db.models import JWT as _JWTModel  # noqa: E402
from app.models.admin import AdminCreate  # noqa: E402
from app.utils.jwt import create_admin_token  # noqa: E402

Base.metadata.create_all(engine)

if getattr(_app_warm.app.state, "zagros", None) is None:
    from app.platform.runtime import PlatformRuntime as _PRT

    _rt = _PRT.from_env()
    _rt.verify_schema()
    _app_warm.app.state.zagros = _rt

with GetDB() as _db:
    if _db.query(_JWTModel).first() is None:
        _db.add(_JWTModel(id=1, secret_key="cd" * 32))
        _db.commit()

pytestmark = pytest.mark.skipif(not _HAS, reason="full panel requirements not installed")

_client = TestClient(_app_warm.app)
_counter = 0


def _runtime():
    return _app_warm.app.state.zagros


def _uniq(prefix: str) -> str:
    global _counter
    _counter += 1
    return f"{prefix}{_counter}{uuid.uuid4().hex[:6]}"


_TEST_PW = "pw-" + "services-1"


_admin_names: list[str] = []


def _make_admin(sudo: bool, **kw) -> str:
    name = _uniq("adm")
    _admin_names.append(name)
    with GetDB() as db:
        crud.create_admin(db, AdminCreate(
            username=name, password=_TEST_PW, is_sudo=sudo, **kw))
    return name


def _token(username: str, sudo: bool) -> dict:
    return {"Authorization": f"Bearer {create_admin_token(username, is_sudo=sudo)}"}


def _sudo() -> dict:
    return _token(_make_admin(True), True)


def _auth(token: dict) -> dict:
    return token


def _recording_driver(core_id: str, protocol: str):
    from app.cores.base import BaseCoreDriver
    from app.cores.types import (
        Capability,
        CoreMetadata,
        CoreState,
        CoreStatus,
        HealthStatus,
    )

    class Recording(BaseCoreDriver):
        metadata = CoreMetadata(
            id=core_id, name=core_id, protocols=[protocol],
            capabilities={Capability.USER_MANAGEMENT, Capability.SUSPEND_RESUME})

        def __init__(self, settings=None):
            super().__init__(settings)
            self.created: list[str] = []
            self.deleted: list[str] = []
            self.suspended: list[str] = []
            self.resumed: list[str] = []

        async def start(self): pass
        async def stop(self): pass

        async def status(self):
            return CoreStatus(core_id=core_id, state=CoreState.RUNNING,
                              health=HealthStatus.HEALTHY, core_version="1.0")

        async def get_logs(self, tail=200):
            yield "rec"

        async def create_account(self, account) -> None:
            account.settings.setdefault("secret", f"gen-{account.account_id}")
            self.created.append(account.account_id)

        async def update_account(self, account) -> None:
            await self.create_account(account)

        async def delete_account(self, account_id: str) -> None:
            self.deleted.append(account_id)

        async def suspend_account(self, account_id: str) -> None:
            self.suspended.append(account_id)

        async def resume_account(self, account) -> None:
            self.resumed.append(account.account_id)

        async def build_client_config(self, account, node=None):
            return "x://config"

        async def sync_accounts(self, accounts): pass

    driver = Recording()
    _runtime().core_manager.attach(core_id, driver, enabled=True)
    return driver


def _stub_catalog(monkeypatch, core_id: str, protocol: str, tags: list[str]):
    from app.platform import provisioning
    from app.platform.inbounds import CatalogGroup, CatalogInbound

    group = CatalogGroup(core_id=core_id, name=core_id, enabled=True,
                         inbounds=[CatalogInbound(tag=t, protocol=protocol)
                                   for t in tags])

    async def _fake(runtime):
        from app.platform.inbounds import catalog as real
        groups = await real(runtime)
        for g in groups:
            if g.core_id == core_id:
                g.inbounds = group.inbounds
                break
        else:
            groups.append(group)
        return groups

    monkeypatch.setattr(provisioning, "build_inbound_catalog", _fake)


def _core_host(core_id: str, tag: str, remark: str = "host") -> int:
    from app.persistence.models import CoreHostModel

    sf = _runtime().session_factory
    with sf() as s:
        row = CoreHostModel(core_id=core_id, inbound_tag=tag, remark=remark,
                            address="203.0.113.10", port=443, extras={})
        s.add(row)
        s.commit()
        return row.id


def _legacy_host(tag: str = "Shadowsocks TCP", remark: str = "legacy host") -> int:
    from app.db.models import ProxyHost

    with GetDB() as db:
        inbound = crud.get_or_create_inbound(db, tag)
        host = ProxyHost(remark=remark, address="203.0.113.20", port=1080,
                         inbound_tag=tag)
        db.add(host)
        db.commit()
        return host.id


_default_service_id = None


def _default_service() -> int:
    global _default_service_id
    if _default_service_id is None:
        svc = _make_service(_sudo(), [{"core_id": "xray",
                                       "legacy_host_id": _legacy_host()}])
        _default_service_id = svc["id"]
    return _default_service_id


def _create_user(token: dict, proxies=None, **kw) -> str:
    name = _uniq("usr")
    kw.setdefault("service_id", _default_service())
    r = _client.post("/api/user", headers=token, json={
        "username": name, **kw})
    assert r.status_code == 200, r.text
    return name


def _make_service(token: dict, hosts: list, **kw) -> dict:
    r = _client.post("/api/zagros/services", headers=token,
                     json={"name": _uniq("svc"), "hosts": hosts, **kw})
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------- #
# gate: creation
# --------------------------------------------------------------------- #

def test_sudo_direct_grant_creation_rejected_both_apis():
    token = _sudo()
    name = _uniq("usr")
    # zagros API: core_access grant, no service
    r = _client.post("/api/zagros/users", headers=token, json={
        "username": name, "core_access": {"wireguard": ["wg0"]}})
    assert r.status_code == 422, r.text
    assert "Service" in r.text
    # zagros API: proxies grant, no service
    r = _client.post("/api/zagros/users", headers=token, json={
        "username": name, "proxies": {"shadowsocks": {}}})
    assert r.status_code == 422, r.text
    # zagros API: nothing at all
    r = _client.post("/api/zagros/users", headers=token, json={
        "username": name})
    assert r.status_code == 422, r.text
    # legacy API: proxies only (the old Marzban shape)
    r = _client.post("/api/user", headers=token, json={
        "username": name, "proxies": {"shadowsocks": {}}})
    assert r.status_code == 422, r.text
    assert "Service" in r.text
    # legacy API: explicit core_access
    r = _client.post("/api/user", headers=token, json={
        "username": name, "core_access": {"wireguard": ["wg0"]}})
    assert r.status_code == 422, r.text
    # legacy API: service + direct grant together still refused
    r = _client.post("/api/user", headers=token, json={
        "username": name, "service_id": _default_service(),
        "proxies": {"shadowsocks": {}}})
    assert r.status_code == 422, r.text
    # nothing was created
    r = _client.get(f"/api/user/{name}", headers=token)
    assert r.status_code == 404


def test_non_sudo_direct_grant_creation_rejected():
    rep = _token(_make_admin(False), False)
    name = _uniq("usr")
    r = _client.post("/api/zagros/users", headers=rep, json={
        "username": name, "core_access": {"wireguard": ["wg0"]}})
    assert r.status_code == 422, r.text
    assert "Service" in r.text
    r = _client.post("/api/user", headers=rep, json={
        "username": name, "proxies": {"shadowsocks": {}}})
    assert r.status_code == 422, r.text


def test_service_based_creation_works_both_apis():
    token = _sudo()
    sid = _default_service()
    name = _uniq("usr")
    r = _client.post("/api/zagros/users", headers=token, json={
        "username": name, "service_id": sid})
    assert r.status_code in (200, 201), r.text
    assert r.json()["service_id"] == sid
    name2 = _uniq("usr")
    r = _client.post("/api/user", headers=token, json={
        "username": name2, "service_id": sid})
    assert r.status_code == 200, r.text
    assert r.json()["service_id"] == sid
    assert r.json()["inbounds"].get("shadowsocks")


# --------------------------------------------------------------------- #
# gate: update
# --------------------------------------------------------------------- #

def test_direct_grant_update_and_unassign_rejected():
    token = _sudo()
    sid = _default_service()
    name = _uniq("usr")
    r = _client.post("/api/user", headers=token, json={
        "username": name, "service_id": sid})
    assert r.status_code == 200, r.text
    # direct grants on update
    r = _client.put(f"/api/user/{name}", headers=token, json={
        "core_access": {"wireguard": ["wg0"]}})
    assert r.status_code == 422, r.text
    r = _client.put(f"/api/zagros/users/{name}", headers=token, json={
        "core_access": {"wireguard": ["wg0"]}})
    assert r.status_code == 422, r.text
    # unassigning the service
    r = _client.put(f"/api/user/{name}", headers=token, json={
        "service_id": None})
    assert r.status_code == 422, r.text
    r = _client.put(f"/api/zagros/users/{name}", headers=token, json={
        "service_id": None})
    assert r.status_code == 422, r.text
    # non-grant edit still fine
    r = _client.put(f"/api/user/{name}", headers=token, json={
        "note": "still editable"})
    assert r.status_code == 200, r.text
    assert r.json()["service_id"] == sid


def test_bulk_create_requires_service():
    token = _sudo()
    r = _client.post("/api/zagros/users/bulk-create", headers=token, json={
        "count": 1, "prefix": _uniq("bulk")})
    assert r.status_code == 422, r.text
    assert "Service" in r.text
    r = _client.post("/api/zagros/users/bulk-create", headers=token, json={
        "count": 1, "prefix": _uniq("bulk"),
        "service_id": _default_service()})
    assert r.status_code in (200, 201), r.text


# --------------------------------------------------------------------- #
# grandfathered existing users
# --------------------------------------------------------------------- #

def test_grandfathered_user_keeps_access_and_subscription():
    """A pre-gate user (direct proxies, service_id=None) keeps working:
    subscription serves, non-grant edits pass, and assigning a service
    later is allowed."""
    from app.models.user import UserCreate

    token = _sudo()
    name = _uniq("old")
    with GetDB() as db:
        admin_name = _admin_names[-1]
        from app.db.models import Admin
        admin = db.query(Admin).filter_by(username=admin_name).first()
        dbuser = crud.create_user(db, UserCreate(
            username=name, proxies={"shadowsocks": {}}), admin=admin)
        _ = dbuser.admin
        for _p in dbuser.proxies:
            _ = _p.excluded_inbounds
        from app.platform import provisioning
        from app.utils import job_loop
        job_loop.run(provisioning.sync_user(_runtime(), dbuser, None))
    # subscription still serves
    r = _client.post(f"/api/zagros/users/by-username/{name}/subscription-token",
                     headers=token)
    assert r.status_code == 200, r.text
    path = r.json()["path"]
    r = _client.get(path, headers={"accept": "*/*",
                                   "user-agent": "v2rayNG/1.8.5"})
    assert r.status_code == 200, r.text[:300]
    # non-grant edit passes
    r = _client.put(f"/api/user/{name}", headers=token, json={
        "note": "grandfathered"})
    assert r.status_code == 200, r.text
    assert r.json()["service_id"] is None
    # direct grant edit still refused
    r = _client.put(f"/api/user/{name}", headers=token, json={
        "core_access": {"wireguard": ["wg0"]}})
    assert r.status_code == 422, r.text
    # assigning a service is the way forward
    r = _client.put(f"/api/user/{name}", headers=token, json={
        "service_id": _default_service()})
    assert r.status_code == 200, r.text
    assert r.json()["service_id"] == _default_service()


# --------------------------------------------------------------------- #
# assignment gate (2026-12-11): rep only on assigned services
# --------------------------------------------------------------------- #

def _rep_with_services():
    """(rep_token, assigned_id, unassigned_id) — fresh rep + services."""
    sudo = _sudo()
    rep_name = _make_admin(False)
    with GetDB() as db:
        rep_id = crud.get_admin(db, rep_name).id
    host = [{"core_id": "xray", "legacy_host_id": _legacy_host()}]
    assigned = _make_service(sudo, host, admin_ids=[rep_id])["id"]
    unassigned = _make_service(sudo, host)["id"]
    return _token(rep_name, False), assigned, unassigned


def test_rep_create_on_unassigned_service_rejected_all_paths():
    rep, assigned, unassigned = _rep_with_services()
    # zagros API
    name = _uniq("usr")
    r = _client.post("/api/zagros/users", headers=rep, json={
        "username": name, "service_id": unassigned})
    assert r.status_code == 403, r.text
    assert "not assigned" in r.text
    # legacy API
    r = _client.post("/api/user", headers=rep, json={
        "username": name, "service_id": unassigned})
    assert r.status_code == 403, r.text
    assert "not assigned" in r.text
    # legacy setservice-<id> tag shape (zagros API inbound detection)
    r = _client.post("/api/zagros/users", headers=rep, json={
        "username": name,
        "inbounds": {"shadowsocks": [f"setservice-{unassigned}"]}})
    assert r.status_code == 403, r.text
    # bulk-create: whole batch refused, nobody created
    prefix = _uniq("bulk")
    r = _client.post("/api/zagros/users/bulk-create", headers=rep, json={
        "count": 2, "prefix": prefix, "service_id": unassigned})
    assert r.status_code == 403, r.text
    # nothing was created by any refused path
    r = _client.get(f"/api/user/{name}", headers=_sudo())
    assert r.status_code == 404
    with GetDB() as db:
        assert crud.get_user(db, name) is None
        from app.db.models import User as _U
        assert db.query(_U).filter(
            _U.username.like(prefix + "%")).count() == 0


def test_rep_create_on_assigned_service_works_and_sudo_unaffected():
    rep, assigned, unassigned = _rep_with_services()
    name = _uniq("usr")
    r = _client.post("/api/zagros/users", headers=rep, json={
        "username": name, "service_id": assigned})
    assert r.status_code in (200, 201), r.text
    assert r.json()["service_id"] == assigned
    name2 = _uniq("usr")
    r = _client.post("/api/user", headers=rep, json={
        "username": name2, "service_id": assigned})
    assert r.status_code == 200, r.text
    assert r.json()["service_id"] == assigned
    r = _client.post("/api/zagros/users/bulk-create", headers=rep, json={
        "count": 1, "prefix": _uniq("bulk"), "service_id": assigned})
    assert r.status_code in (200, 201), r.text
    assert r.json()["created_count"] == 1
    # sudo may create on the service the rep is NOT assigned to
    name3 = _uniq("usr")
    r = _client.post("/api/zagros/users", headers=_sudo(), json={
        "username": name3, "service_id": unassigned})
    assert r.status_code in (200, 201), r.text
    assert r.json()["service_id"] == unassigned


def test_rep_service_change_to_unassigned_rejected():
    rep, assigned, unassigned = _rep_with_services()
    name = _uniq("usr")
    r = _client.post("/api/zagros/users", headers=rep, json={
        "username": name, "service_id": assigned})
    assert r.status_code in (200, 201), r.text
    # zagros modify -> unassigned
    r = _client.put(f"/api/zagros/users/{name}", headers=rep, json={
        "service_id": unassigned})
    assert r.status_code == 403, r.text
    # legacy modify -> unassigned
    r = _client.put(f"/api/user/{name}", headers=rep, json={
        "service_id": unassigned})
    assert r.status_code == 403, r.text
    # bulk change_service -> unassigned
    r = _client.post("/api/zagros/users/actions", headers=rep, json={
        "action": "change_service", "target_service_id": unassigned,
        "usernames": [name]})
    assert r.status_code == 403, r.text
    # user untouched: still on the assigned service
    with GetDB() as db:
        assert crud.get_user(db, name).service_id == assigned
    # unchanged service echo + non-grant edit still works (existing
    # users stay editable)
    r = _client.put(f"/api/zagros/users/{name}", headers=rep, json={
        "service_id": assigned, "note": "still mine"})
    assert r.status_code == 200, r.text
    assert r.json()["service_id"] == assigned
    # subscription still serves for the existing user
    r = _client.post(
        f"/api/zagros/users/by-username/{name}/subscription-token",
        headers=rep)
    assert r.status_code == 200, r.text
    r = _client.get(r.json()["path"], headers={
        "accept": "*/*", "user-agent": "v2rayNG/1.8.5"})
    assert r.status_code == 200, r.text[:300]
