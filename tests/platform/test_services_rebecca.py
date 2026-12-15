"""Block A — Rebecca Services (seam map §1, checklist A-0…A-9).

Full HTTP stack (same env-pinned pattern as test_user_core_access):
recording driver doubles attach to the live runtime; the catalog read
is stubbed per test. Covers: route coverage (R-DP6), CRUD + validations
verbatim, permission scoping, the §1.2 translation funnel with its
step-4 assertion (R-DP1), the dual-cap state matrix (R-DP2), fold
accrual + coefficient composition (R-DP4 / A-guard #4), fold-failure
injection (A-guard #1), reset semantics, the admin-payload sync, the
auth gate, per-service user scoping, analytics, auto-inbound guards.
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgsvc-"))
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



def _assign(admin_name: str, service_id: int) -> None:
    """Assignment gate (2026-12-11): a rep creates only on assigned
    services — fixture reps get the link a real owner would give."""
    from app.platform import services as _svc
    with GetDB() as db:
        admin_id = crud.get_admin(db, admin_name).id
    _svc.upsert_link(_runtime().session_factory, admin_id, service_id)

def _make_service(token: dict, hosts: list, **kw) -> dict:
    r = _client.post("/api/zagros/services", headers=token,
                     json={"name": _uniq("svc"), "hosts": hosts, **kw})
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------- #
# A-2 / R-DP6 — route coverage
# --------------------------------------------------------------------- #

def test_services_routes_registered_and_mapped():
    import app.platform.admin_api  # noqa: F401 — registration is import-driven
    from app import admin_permissions as perms
    from app.platform.routers import zagros_admin_router

    service_routes = []
    for route in zagros_admin_router.routes:
        if "/services" not in getattr(route, "path", ""):
            continue
        for method in getattr(route, "methods", None) or []:
            if method in ("HEAD", "OPTIONS"):
                continue
            service_routes.append((method, route.path))
            section, _ = perms.classify_request(route.path, method)
            assert section == "services", f"{method} {route.path} unmapped"
    assert len(service_routes) >= 13  # 14 minus #9 (Block B's bulk engine)


# --------------------------------------------------------------------- #
# A-6 — CRUD + verbatim validations
# --------------------------------------------------------------------- #

def test_service_crud_and_validations():
    token = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch1 = _core_host(core_id, "wg-a")
    lh = _legacy_host()

    # no hosts -> 400
    r = _client.post("/api/zagros/services", headers=token,
                     json={"name": _uniq("svc"), "hosts": []})
    assert r.status_code == 400
    # flow -> 400 verbatim
    r = _client.post("/api/zagros/services", headers=token, json={
        "name": _uniq("svc"), "flow": "xtls-rprx-vision",
        "hosts": [{"core_id": core_id, "core_host_id": ch1}]})
    assert r.status_code == 400
    assert r.json()["detail"] == \
        "Flow is configured on VLESS inbounds, not services"
    # duplicate host ids -> 400 verbatim
    r = _client.post("/api/zagros/services", headers=token, json={
        "name": _uniq("svc"),
        "hosts": [{"core_id": core_id, "core_host_id": ch1},
                  {"core_id": core_id, "core_host_id": ch1}]})
    assert r.status_code == 400
    assert r.json()["detail"] == \
        "Duplicate host ids are not allowed in a service"
    # unknown host -> 400 verbatim
    r = _client.post("/api/zagros/services", headers=token, json={
        "name": _uniq("svc"),
        "hosts": [{"core_id": core_id, "core_host_id": 999999}]})
    assert r.status_code == 400
    assert r.json()["detail"] == "One or more hosts could not be found"

    name = _uniq("svc")
    r = _client.post("/api/zagros/services", headers=token, json={
        "name": name, "description": "d",
        "hosts": [{"core_id": "xray", "legacy_host_id": lh},
                  {"core_id": core_id, "core_host_id": ch1}],
        "usage_coefficient": 1.5})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["name"] == name and body["host_count"] == 2
    assert body["broken"] is False and body["has_hosts"] is True
    assert [h["inbound_tag"] for h in body["hosts"]] == \
        ["Shadowsocks TCP", "wg-a"]
    assert body["usage_coefficient"] == 1.5

    # duplicate name -> 409 verbatim
    r = _client.post("/api/zagros/services", headers=token, json={
        "name": name, "hosts": [{"core_id": core_id, "core_host_id": ch1}]})
    assert r.status_code == 409
    assert r.json()["detail"] == "Service already exists"

    # list + summary shape
    r = _client.get("/api/zagros/services", headers=token)
    assert r.status_code == 200
    assert any(s["id"] == body["id"] for s in r.json()["services"])
    r = _client.get("/api/zagros/services?limit=none", headers=token)
    assert r.status_code == 200 and r.json()["total"] >= 1


def test_service_permissions_scoping():
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])

    reseller = _make_admin(False)
    rtoken = _token(reseller, False)
    # unlinked: list is empty-scoped, detail 404 (no existence leak)
    r = _client.get("/api/zagros/services", headers=rtoken)
    assert r.status_code == 200
    assert all(s["id"] != service["id"] for s in r.json()["services"])
    r = _client.get(f"/api/zagros/services/{service['id']}", headers=rtoken)
    assert r.status_code == 404
    # mutations are sudo-only even for reads the matrix would allow
    r = _client.post("/api/zagros/services", headers=rtoken, json={
        "name": _uniq("svc"), "hosts": [{"rhost_id": service["host_ids"][0]}]})
    assert r.status_code == 403

    # link the reseller -> detail visible, mutation still 403
    with GetDB() as db:
        admin_row = crud.get_admin(db, reseller)
    r = _client.put(f"/api/zagros/services/{service['id']}", headers=sudo,
                    json={"admin_ids": [admin_row.id]})
    assert r.status_code == 200, r.text
    r = _client.get(f"/api/zagros/services/{service['id']}", headers=rtoken)
    assert r.status_code == 200
    r = _client.put(f"/api/zagros/services/{service['id']}", headers=rtoken,
                    json={"description": "nope"})
    assert r.status_code == 403

    # matrix-hidden section -> the router guard itself refuses
    hidden = _make_admin(False, permissions={
        "v": 1, "sections": {"services": "hidden"}, "inbounds": None})
    r = _client.get("/api/zagros/services", headers=_token(hidden, False))
    assert r.status_code == 403


# --------------------------------------------------------------------- #
# A-0 — bind funnel: wrap-once + dangling
# --------------------------------------------------------------------- #

def test_bind_rhost_wrap_once_and_dangling():
    from app.platform import services as svc

    sf = _runtime().session_factory
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch = _core_host(core_id, "wg-a")
    first = svc.bind_rhost(sf, core_id=core_id, core_host_id=ch)
    second = svc.bind_rhost(sf, core_id=core_id, core_host_id=ch)
    assert first["id"] == second["id"]  # one rhost per presentation row
    assert first["inbound_tag"] == "wg-a"  # tag copied from the row

    # dangling: delete the presentation row underneath the rhost
    from app.persistence.models import CoreHostModel
    with sf() as s:
        s.delete(s.get(CoreHostModel, ch))
        s.commit()
    view = svc.rhost_view(sf, first)
    assert view["dangling"] is True and view["is_disabled"] is True


# --------------------------------------------------------------------- #
# A-3 / R-DP1 — the translation funnel
# --------------------------------------------------------------------- #

def test_set_user_service_translation(monkeypatch):
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    driver = _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a", "wg-b"])
    ch_a = _core_host(core_id, "wg-a")
    ch_b = _core_host(core_id, "wg-b")
    lh = _legacy_host()
    svc_a = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch_a},
                                 {"core_id": "xray", "legacy_host_id": lh}])
    svc_b = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch_b}])

    username = _create_user(sudo)
    rt = _runtime()
    with GetDB() as db:
        user = crud.get_user(db, username)
        crud.set_user_service(db, user, svc_a["id"], runtime=rt)
    # grants equal the derivation (the step-4 assertion already ran)
    grants = asyncio.run(__import__(
        "app.platform.provisioning", fromlist=["grants_of"]).grants_of(
            rt, username))
    assert grants == {core_id: ["wg-a"]}
    assert any(a.endswith(".wireguard") for a in driver.created)
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.service_id == svc_a["id"]
        # legacy side: shadowsocks row kept (service has the legacy host),
        # nothing excluded (the fixture config has exactly that inbound)
        assert [p.type.value for p in user.proxies] == ["shadowsocks"]
        assert user.inbounds == {"shadowsocks": ["Shadowsocks TCP"]}

    # move to service B (no legacy host): grants switch, proxies removed
    with GetDB() as db:
        user = crud.get_user(db, username)
        crud.set_user_service(db, user, svc_b["id"], runtime=rt)
    from app.platform import provisioning
    grants = asyncio.run(provisioning.grants_of(rt, username))
    assert grants == {core_id: ["wg-b"]}
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.proxies == []

    # unassign: membership clears, access shape left operator-managed
    with GetDB() as db:
        user = crud.get_user(db, username)
        crud.set_user_service(db, user, None, runtime=rt)
        assert user.service_id is None
    grants = asyncio.run(provisioning.grants_of(rt, username))
    assert grants == {core_id: ["wg-b"]}


def test_service_content_edit_refresh_and_reorder_skip(monkeypatch):
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a", "wg-b"])
    ch_a = _core_host(core_id, "wg-a")
    ch_b = _core_host(core_id, "wg-b")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch_a}])
    username = _create_user(sudo)
    rt = _runtime()
    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, username),
                              service["id"], runtime=rt)
    from app.platform import provisioning
    assert asyncio.run(provisioning.grants_of(rt, username)) == \
        {core_id: ["wg-a"]}

    # tag-set change -> members refreshed through the funnel
    r = _client.put(f"/api/zagros/services/{service['id']}", headers=sudo,
                    json={"hosts": [{"rhost_id": service["host_ids"][0]},
                                    {"core_id": core_id, "core_host_id": ch_b}]})
    assert r.status_code == 200, r.text
    assert asyncio.run(provisioning.grants_of(rt, username)) == \
        {core_id: ["wg-a", "wg-b"]}


def _record_xray_pushes(monkeypatch):
    """Record legacy-core hot-pushes: [(username, {proxy types})]."""
    from app.xray import operations

    updated: list = []
    removed: list = []

    def _snap(dbuser):
        return (dbuser.username,
                {getattr(p.type, "value", p.type) for p in dbuser.proxies})

    monkeypatch.setattr(operations, "update_user",
                        lambda dbuser: updated.append(_snap(dbuser)))
    monkeypatch.setattr(operations, "remove_user",
                        lambda dbuser: removed.append(_snap(dbuser)))
    return updated, removed


def test_service_legacy_edit_hot_pushes_running_xray(monkeypatch):
    """Bug 3: adding/removing a legacy host on a service must reach the
    RUNNING legacy Xray core via the §1.2 funnel — the bridge skips the
    legacy driver, so without the push the new link is delivered but
    not served (and a removal never revokes) until a manual restart."""
    sudo = _sudo()
    # the fixture core config carries only Shadowsocks; stub a VMess
    # inbound into it so the service can gain a second legacy protocol
    from app import xray as _xray

    vmess_tag = _uniq("VMess-")
    monkeypatch.setitem(_xray.config.inbounds_by_protocol, "vmess",
                        [{"tag": vmess_tag, "protocol": "vmess"}])
    monkeypatch.setitem(_xray.config.inbounds_by_tag, vmess_tag,
                        {"tag": vmess_tag, "protocol": "vmess"})
    lh_a = _legacy_host()  # Shadowsocks TCP
    lh_b = _legacy_host(vmess_tag, remark="vmess host")
    service = _make_service(sudo, [{"core_id": "xray",
                                    "legacy_host_id": lh_a}])
    active = _create_user(sudo)
    disabled = _create_user(sudo)
    rt = _runtime()
    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, active),
                              service["id"], runtime=rt)
        crud.set_user_service(db, crud.get_user(db, disabled),
                              service["id"], runtime=rt)
        from app.models.user import UserStatus

        crud.get_user(db, disabled).status = UserStatus.disabled
        db.commit()

    updated, removed = _record_xray_pushes(monkeypatch)
    hosts_ab = [{"rhost_id": service["host_ids"][0]},
                {"core_id": "xray", "legacy_host_id": lh_b}]

    # add the VMess host -> exactly one update per active member (with
    # the vmess proxy already rebuilt), remove for the disabled member
    r = _client.put(f"/api/zagros/services/{service['id']}", headers=sudo,
                    json={"hosts": hosts_ab})
    assert r.status_code == 200, r.text
    assert updated == [(active, {"shadowsocks", "vmess"})]
    assert [name for name, _ in removed] == [disabled]
    with GetDB() as db:
        user = crud.get_user(db, active)
        assert {p.type.value for p in user.proxies} == \
            {"shadowsocks", "vmess"}

    # pure reorder -> tag set unchanged -> no refresh, no push at all
    updated.clear()
    removed.clear()
    r = _client.put(f"/api/zagros/services/{service['id']}", headers=sudo,
                    json={"hosts": list(reversed(hosts_ab))})
    assert r.status_code == 200, r.text
    assert updated == [] and removed == []

    # remove the VMess host -> update again (vmess gone from the push),
    # disabled member removed again
    r = _client.put(f"/api/zagros/services/{service['id']}", headers=sudo,
                    json={"hosts": [hosts_ab[0]]})
    assert r.status_code == 200, r.text
    assert updated == [(active, {"shadowsocks"})]
    assert [name for name, _ in removed] == [disabled]


def test_service_limit_marker_flip_hot_pushes_running_xray(monkeypatch):
    """Adjacent gap: a §1.4 reconcile marker flip re-syncs the bridge
    but must also push the legacy core — suspend revokes live, revive
    re-adds live. Includes the funnel interaction: set_user_service
    whose own reconcile flips the marker must not re-add the member."""
    sudo = _sudo()
    lh = _legacy_host()
    reseller = _make_admin(False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
    service = _make_service(sudo, [{"core_id": "xray",
                                    "legacy_host_id": lh}],
                            admin_ids=[reseller_id])
    sid = service["id"]
    username = _uniq("usr")
    r = _client.post("/api/user", headers=_token(reseller, False), json={
        "username": username, "service_id": sid})
    assert r.status_code == 200, r.text

    rt = _runtime()
    from app.platform import services as svc

    sf = rt.session_factory
    with GetDB() as db:
        admin_row = crud.get_admin(db, reseller)
        admin_row.use_service_limits = True
        db.commit()
    # link cap already exhausted, marker not yet flipped
    svc.upsert_link(sf, reseller_id, sid,
                    {"data_limit": 1000, "traffic_limit_mode": "used_traffic",
                     "used_traffic": 1000})

    updated, removed = _record_xray_pushes(monkeypatch)
    # the funnel's own reconcile flips the marker mid-call: the member
    # is removed from the live core and NEVER re-added by the funnel push
    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, username), sid,
                              runtime=rt)
    assert updated == []
    assert removed and all(name == username for name, _ in removed)
    with GetDB() as db:
        assert crud.get_user(db, username).service_limit_disabled_at \
            is not None

    # cap lifted -> reconcile revive re-adds on the live core, once
    updated.clear()
    removed.clear()
    svc.upsert_link(sf, reseller_id, sid, {"data_limit": 10 ** 12})
    asyncio.run(svc.reconcile_service_link(rt, reseller_id, sid))
    assert [name for name, _ in updated] == [username]
    assert removed == []

    # cap exhausted again -> reconcile suspend revokes live, once
    updated.clear()
    svc.upsert_link(sf, reseller_id, sid, {"data_limit": 1000})
    asyncio.run(svc.reconcile_service_link(rt, reseller_id, sid))
    assert updated == []
    assert [name for name, _ in removed] == [username]


# --------------------------------------------------------------------- #
# A-6 — link limits endpoint + reset-usage semantics
# --------------------------------------------------------------------- #

def test_link_limits_endpoint_and_reset_usage():
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch = _core_host(core_id, "wg-a")
    reseller = _make_admin(False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
    service = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch}],
        admin_ids=[reseller_id])
    sid = service["id"]

    # missing link -> 404 verbatim
    r = _client.put(f"/api/zagros/services/{sid}/admins/999999/limits",
                    headers=sudo, json={"data_limit": 5})
    assert r.status_code == 404
    assert r.json()["detail"] == "Admin service link not found"

    # string numerics normalize by rounding; mode validated
    r = _client.put(f"/api/zagros/services/{sid}/admins/{reseller_id}/limits",
                    headers=sudo, json={"data_limit": "2048",
                                        "traffic_limit_mode": "created_traffic",
                                        "users_limit": 3})
    assert r.status_code == 200, r.text
    assert r.json()["data_limit"] == 2048
    assert r.json()["traffic_limit_mode"] == "created_traffic"
    r = _client.put(f"/api/zagros/services/{sid}/admins/{reseller_id}/limits",
                    headers=sudo, json={"traffic_limit_mode": "bogus"})
    assert r.status_code == 400

    # reset-usage: used/users_usage/link-used zero; lifetime & created &
    # deleted survive (spec §5.3 — lifetime 900 survives)
    from app.platform import services as svc
    sf = _runtime().session_factory
    svc.upsert_link(sf, reseller_id, sid, {
        "used_traffic": 900, "lifetime_used_traffic": 900,
        "created_traffic": 500, "deleted_users_usage": 300})
    with sf() as s:
        from app.persistence.models import ServiceModel
        row = s.get(ServiceModel, sid)
        row.used_traffic = 900
        row.lifetime_used_traffic = 900
        row.users_usage = 900
        s.commit()
    r = _client.post(f"/api/zagros/services/{sid}/reset-usage", headers=sudo)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["used_traffic"] == 0 and body["lifetime_used_traffic"] == 900
    link = svc.get_link(sf, reseller_id, sid)
    assert link["used_traffic"] == 0
    assert link["lifetime_used_traffic"] == 900
    assert link["created_traffic"] == 500
    assert link["deleted_users_usage"] == 300


def test_admin_payload_service_limits_sync():
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])
    reseller = _make_admin(False)

    r = _client.put(f"/api/admin/{reseller}", headers=sudo, json={
        "is_sudo": False, "use_service_limits": True,
        "service_limits": [{"service_id": service["id"], "data_limit": 777,
                            "traffic_limit_mode": "used_traffic"}]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["use_service_limits"] is True
    mine = [l for l in body["service_limits"]
            if l["service_id"] == service["id"]]
    assert mine and mine[0]["data_limit"] == 777

    from app.platform import services as svc
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
    link = svc.get_link(_runtime().session_factory, reseller_id, service["id"])
    assert link is not None and link["data_limit"] == 777


# --------------------------------------------------------------------- #
# A-5 / R-DP2 — dual-cap state matrix
# --------------------------------------------------------------------- #

def test_dual_cap_state_matrix(monkeypatch):
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a"])
    ch = _core_host(core_id, "wg-a")
    reseller = _make_admin(False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
    service = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch}],
        admin_ids=[reseller_id])
    sid = service["id"]
    # create the user UNDER the reseller (owner = the reseller admin)
    username = _uniq("usr")
    r = _client.post("/api/user", headers=_token(reseller, False), json={
        "username": username, "service_id": sid})
    assert r.status_code == 200, r.text

    rt = _runtime()
    from app.platform import services as svc
    sf = rt.session_factory
    with GetDB() as db:
        admin_row = crud.get_admin(db, reseller)
        admin_row.use_service_limits = True
        db.commit()
        crud.set_user_service(db, crud.get_user(db, username), sid, runtime=rt)
    svc.upsert_link(sf, reseller_id, sid,
                    {"data_limit": 1000, "traffic_limit_mode": "used_traffic",
                     "used_traffic": 1000})

    # link cap reached -> service reconcile marks the user (accounts off)
    asyncio.run(svc.reconcile_service_link(rt, reseller_id, sid))
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.service_limit_disabled_at is not None
        assert user.status.value == "active"  # marker, not a status flip
    row = rt.users.get_user_by_username(username)
    accounts = rt.users.accounts_of(row.id)
    assert accounts and all(not a["enabled"] for a in accounts)

    # global consume cap ALSO breached -> global reconciler marks too
    # (lifetime usage = the admin's users' used_traffic + reset logs)
    with GetDB() as db:
        admin_row = crud.get_admin(db, reseller)
        admin_row.traffic_consume_limit = 1
        crud.get_user(db, username).used_traffic = 5000
        db.commit()
        crud.enforce_admin_consumption(db, admin_row)
        user = crud.get_user(db, username)
        assert user.admin_limit_disabled is True

    # link cap lifted -> service marker clears; global marker REMAINS
    # (no flip-flop: the user stays off until BOTH owners clear)
    svc.upsert_link(sf, reseller_id, sid, {"data_limit": 10 ** 12})
    asyncio.run(svc.reconcile_service_link(rt, reseller_id, sid))
    asyncio.run(svc.reconcile_service_link(rt, reseller_id, sid))
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.service_limit_disabled_at is None
        assert user.admin_limit_disabled is True
    row = rt.users.get_user_by_username(username)
    assert all(not a["enabled"] for a in rt.users.accounts_of(row.id))

    # consume cap lifted -> global owner revives; decision (§0.3) frees
    # the accounts again
    with GetDB() as db:
        admin_row = crud.get_admin(db, reseller)
        admin_row.traffic_consume_limit = None
        db.commit()
        changed = crud.enforce_admin_consumption(db, admin_row)
        assert changed["reactivated"]
        user = crud.get_user(db, username)
        from app.platform import provisioning
        asyncio.run(provisioning.sync_user(rt, user, None))
    row = rt.users.get_user_by_username(username)
    assert all(a["enabled"] for a in rt.users.accounts_of(row.id))


def test_alloc_axis_steps_back_only_for_service_users():
    reseller = _make_admin(False)
    with GetDB() as db:
        admin_row = crud.get_admin(db, reseller)
        admin_row.traffic_alloc_limit = 100
        admin_row.use_service_limits = True
        db.commit()
    _assign(reseller, _default_service())
    username = _uniq("usr")
    r = _client.post("/api/user", headers=_token(reseller, False), json={
        "username": username, "service_id": _default_service(),
        "data_limit": 10})
    assert r.status_code == 200, r.text
    with GetDB() as db:
        dbuser = crud.get_user(db, username)
        dbuser.service_id = 424242  # membership is what the predicate reads
        db.commit()
        # would exceed the global budget (10 + 5000 > 100) — skipped
        crud._check_user_update_limits(db, dbuser, 5000)
        dbuser.service_id = None
        db.commit()
        with pytest.raises(crud.AdminLimitError):
            crud._check_user_update_limits(db, dbuser, 5000)


# --------------------------------------------------------------------- #
# A-9 — analytics
# --------------------------------------------------------------------- #

def test_analytics_endpoints(monkeypatch):
    sudo = _sudo()
    sudo_name = _admin_names[-1]
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a"])
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])
    sid = service["id"]
    username = _create_user(sudo)
    rt = _runtime()
    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, username), sid, runtime=rt)
    row = rt.users.get_user_by_username(username)
    from datetime import datetime, timezone

    from app.persistence.models import UsageRecordModel
    with rt.session_factory() as s:
        s.add(UsageRecordModel(user_id=row.id, core_id=core_id,
                               account_id="a1", uplink_bytes=300,
                               downlink_bytes=700,
                               recorded_at=datetime.now(timezone.utc)))
        s.commit()
    r = _client.get(f"/api/zagros/services/{sid}/usage/timeseries",
                    headers=sudo)
    assert r.status_code == 200, r.text
    assert sum(p["used_traffic"] for p in r.json()["points"]) == 1000
    r = _client.get(f"/api/zagros/services/{sid}/usage/admins", headers=sudo)
    assert r.status_code == 200
    assert any(a["username"] == "Unassigned" for a in r.json()["admins"])
    # admin-timeseries for the owner's legacy admin id carries the usage;
    # admin_id=null is the unassigned bucket (this user HAS an owner -> 0)
    with GetDB() as db:
        owner_id = crud.get_admin(db, sudo_name).id
    r = _client.get(
        f"/api/zagros/services/{sid}/usage/admin-timeseries"
        f"?admin_id={owner_id}", headers=sudo)
    assert r.status_code == 200
    assert sum(p["used_traffic"] for p in r.json()["points"]) == 1000
    r = _client.get(
        f"/api/zagros/services/{sid}/usage/admin-timeseries?admin_id=null",
        headers=sudo)
    assert r.status_code == 200
    assert sum(p["used_traffic"] for p in r.json()["points"]) == 0
    # analytics are sudo-only outright
    reseller = _make_admin(False)
    r = _client.get(f"/api/zagros/services/{sid}/usage/timeseries",
                    headers=_token(reseller, False))
    assert r.status_code == 403


# --------------------------------------------------------------------- #
# #8 — per-service users scoping
# --------------------------------------------------------------------- #

def test_service_users_endpoint_scoping(monkeypatch):
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a"])
    ch = _core_host(core_id, "wg-a")
    reseller = _make_admin(False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
    service = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch}],
        admin_ids=[reseller_id])
    sid = service["id"]
    username = _uniq("usr")
    r = _client.post("/api/user", headers=_token(reseller, False), json={
        "username": username, "service_id": sid})
    assert r.status_code == 200, r.text
    rt = _runtime()
    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, username), sid, runtime=rt)

    r = _client.get(f"/api/zagros/services/{sid}/users", headers=sudo)
    assert r.status_code == 200
    assert any(u["username"] == username for u in r.json()["users"])

    # show_user_traffic off on the caller's link -> 403 verbatim
    from app.platform import services as svc
    svc.upsert_link(rt.session_factory, reseller_id, sid,
                    {"show_user_traffic": False})
    r = _client.get(f"/api/zagros/services/{sid}/users",
                    headers=_token(reseller, False))
    assert r.status_code == 403
    assert r.json()["detail"] == "Viewing user traffic is disabled."


# --------------------------------------------------------------------- #
# #5 — delete: unlink guard + transfer
# --------------------------------------------------------------------- #

def test_delete_service_unlink_guard_and_transfer(monkeypatch):
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a", "wg-b"])
    ch_a = _core_host(core_id, "wg-a")
    ch_b = _core_host(core_id, "wg-b")
    reseller = _make_admin(False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
    source = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch_a}],
                           admin_ids=[reseller_id])
    target = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch_b}])
    username = _create_user(sudo)
    rt = _runtime()
    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, username),
                              source["id"], runtime=rt)

    # admins linked + unlink not confirmed -> 400 verbatim
    r = _client.request("DELETE", f"/api/zagros/services/{source['id']}",
                        headers=sudo, json={"mode": "transfer_users",
                                            "target_service_id": target["id"]})
    assert r.status_code == 400
    assert r.json()["detail"] == \
        "Service has admins assigned. Unlink them before deleting."

    r = _client.request("DELETE", f"/api/zagros/services/{source['id']}",
                        headers=sudo, json={"mode": "transfer_users",
                                            "target_service_id": target["id"],
                                            "unlink_admins": True})
    assert r.status_code == 204, r.text
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.service_id == target["id"]
    from app.platform import provisioning
    assert asyncio.run(provisioning.grants_of(rt, username)) == \
        {core_id: ["wg-b"]}
    r = _client.get(f"/api/zagros/services/{source['id']}", headers=sudo)
    assert r.status_code == 404


# --------------------------------------------------------------------- #
# §1.7 — auth gate
# --------------------------------------------------------------------- #

def test_auth_gate_flag_on_and_off():
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch = _core_host(core_id, "wg-a")
    sudo = _sudo()
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])

    # flag ON + exhausted used-mode link -> login refused verbatim
    reseller = _make_admin(False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
        admin_row = crud.get_admin(db, reseller)
        admin_row.use_service_limits = True
        db.commit()
    from app.platform import services as svc
    svc.upsert_link(_runtime().session_factory, reseller_id, service["id"],
                    {"data_limit": 100, "used_traffic": 100,
                     "traffic_limit_mode": "used_traffic"})
    r = _client.post("/api/admin/token", data={
        "username": reseller, "password": _TEST_PW})
    assert r.status_code == 401, r.text
    assert r.json()["detail"] == "admin data limit is exhausted"

    # flag OFF + consume cap reached -> same refusal via the global axis
    reseller2 = _make_admin(False)
    _assign(reseller2, _default_service())
    username = _uniq("usr")
    r = _client.post("/api/user", headers=_token(reseller2, False), json={
        "username": username, "service_id": _default_service()})
    assert r.status_code == 200, r.text
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 5000
        admin_row = crud.get_admin(db, reseller2)
        admin_row.traffic_consume_limit = 100
        db.commit()
    r = _client.post("/api/admin/token", data={
        "username": reseller2, "password": _TEST_PW})
    assert r.status_code == 401, r.text
    assert r.json()["detail"] == "admin data limit is exhausted"


# --------------------------------------------------------------------- #
# A-8 — auto-inbound guards (happy path is proven at G-live; the xray
# binary is intentionally unavailable in the suite)
# --------------------------------------------------------------------- #

def test_auto_inbound_guards():
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])
    sid = service["id"]

    r = _client.delete(f"/api/zagros/services/{sid}/auto-inbound",
                       headers=sudo)
    assert r.status_code == 404
    assert r.json()["detail"] == "Auto inbound not found"

    # an existing legacy inbound row with the auto tag -> create refuses
    with GetDB() as db:
        crud.get_or_create_inbound(db, f"setservice-{sid}")
        db.commit()
    r = _client.post(f"/api/zagros/services/{sid}/auto-inbound", headers=sudo)
    assert r.status_code == 400
    assert r.json()["detail"] == "Auto inbound already exists"

    # an rhost wrapping the auto tag -> delete refuses (seam §1.7)
    other = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])
    lh = _legacy_host(tag=f"setservice-{other['id']}", remark="auto host")
    _make_service(sudo, [{"core_id": "xray", "legacy_host_id": lh}])
    r = _client.delete(f"/api/zagros/services/{other['id']}/auto-inbound",
                       headers=sudo)
    assert r.status_code == 400
    assert r.json()["detail"] == \
        "Inbound has hosts assigned. Remove hosts before deleting."


# --------------------------------------------------------------------- #
# A-4 gates — coefficient composition (S-4 / A-guard #4), fold-failure
# injection (A-guard #1), subscription link stability (§1.6 / spec §5.2)
# --------------------------------------------------------------------- #

def _cumulative_driver(core_id: str):
    """USAGE_ACCOUNTING core double with cumulative counters (the recorder
    tests' shape): class-level backend counters simulate the core's own
    books; a DeltaTracker turns them into per-tick deltas. Its client
    config embeds the account's inbound tags, like a real per-inbound
    profile would differ per inbound."""
    from app.cores.base import BaseCoreDriver
    from app.cores.stats import DeltaTracker
    from app.cores.types import (
        Capability,
        ClientConfig,
        CoreMetadata,
        CoreState,
        CoreStatus,
        HealthStatus,
        UsageRecord,
    )

    class Cumulative(BaseCoreDriver):
        metadata = CoreMetadata(
            id=core_id, name=core_id, protocols=["wireguard"],
            capabilities={Capability.USER_MANAGEMENT,
                          Capability.USAGE_ACCOUNTING})
        backend_counters: dict[str, tuple[int, int]] = {}

        def __init__(self, settings=None):
            super().__init__(settings)
            self._usage = DeltaTracker()

        async def start(self): pass
        async def stop(self): pass

        async def status(self):
            return CoreStatus(core_id=core_id, state=CoreState.RUNNING,
                              health=HealthStatus.HEALTHY, core_version="1.0")

        async def get_logs(self, tail=200):
            yield "cum"

        async def create_account(self, account): pass
        async def update_account(self, account): pass
        async def delete_account(self, account_id): pass
        async def sync_accounts(self, accounts): pass

        async def build_client_config(self, account, node=None):
            tags = ",".join(sorted(
                (account.settings or {}).get("inbound_tags") or []))
            return ClientConfig(
                core_id=core_id, protocol="wireguard", engine="wireguard",
                payload={"format": "share-url",
                         "url": f"wg://{account.account_id}#{tags}"},
                display_name="wg")

        async def get_usage(self, account_ids=None, since=None):
            out = []
            for account_id, (up, down) in type(self).backend_counters.items():
                if account_ids is not None and account_id not in account_ids:
                    continue
                du, dd = self._usage.observe(account_id, up, down)
                out.append(UsageRecord(core_id=core_id, account_id=account_id,
                                       uplink_bytes=du, downlink_bytes=dd))
            return out

    driver = Cumulative()
    _runtime().core_manager.attach(core_id, driver, enabled=True)
    return driver


def _platform_id(username: str) -> int:
    row = _runtime().users.get_user_by_username(username)
    assert row is not None, f"no platform mirror for {username}"
    return int(row.id)


def _member_user(token: dict, core_id: str, account_id: str,
                 service_id: int) -> tuple[str, int]:
    """A user owned by `token`'s admin, with a core account on the
    cumulative core and its service membership set (the legacy column the
    §1.2 funnel maintains — the accrual's attribution source)."""
    username = _create_user(token)
    pid = _platform_id(username)
    _runtime().users.upsert_core_account(
        user_id=pid, core_id=core_id, account_id=account_id,
        protocol="wireguard", enabled=True, settings={})
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.service_id = service_id
        db.commit()
    return username, pid


def _service_counters(service_id: int) -> dict:
    from app.persistence.models import ServiceModel

    with _runtime().session_factory() as s:
        row = s.get(ServiceModel, service_id)
        return {"used": int(row.used_traffic or 0),
                "lifetime": int(row.lifetime_used_traffic or 0),
                "users_usage": int(row.users_usage or 0)}


def _quota_total(pid: int) -> int:
    entry = asyncio.run(_runtime().quota.get(pid))
    return 0 if entry is None else entry.total_bytes


def _run_fold() -> int:
    from app.platform import usage_recorder

    return asyncio.run(usage_recorder.record_once(_runtime()))


def _set_global_coeffs(**kw) -> None:
    from app.platform import settings_kv

    sf = _runtime().session_factory
    for key, value in kw.items():
        settings_kv.save(sf, f"usage_coefficient_{key}", value)


def test_coefficient_composition_replacement_not_compounding():
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    driver = _cumulative_driver(core_id)
    ch = _core_host(core_id, "wg-a")
    reseller_a = _make_admin(False)
    reseller_b = _make_admin(False)
    with GetDB() as db:
        ra_id = crud.get_admin(db, reseller_a).id
        rb_id = crud.get_admin(db, reseller_b).id
    service = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch}],
        admin_ids=[ra_id, rb_id], usage_coefficient=1.5)
    sid = service["id"]
    from app.platform import services as svc
    sf = _runtime().session_factory
    # link A keeps the NULL override (service coefficient applies);
    # link B overrides with 3.0 — a REPLACEMENT, never a compound
    svc.upsert_link(sf, rb_id, sid, {"usage_coefficient": 3.0})
    _assign(reseller_a, _default_service())
    _assign(reseller_b, _default_service())

    user_a, pid_a = _member_user(_token(reseller_a, False), core_id,
                                 "acct-a", sid)
    user_b, pid_b = _member_user(_token(reseller_b, False), core_id,
                                 "acct-b", sid)
    driver.backend_counters["acct-a"] = (1000, 3000)
    driver.backend_counters["acct-b"] = (1000, 3000)

    # global KV billing coefficient 2.0 — already inside B_u (S-4)
    _set_global_coeffs(billing=2.0, quota=1.0, master=1.0)
    try:
        applied = _run_fold()
    finally:
        _set_global_coeffs(billing=1.0)
    assert applied >= 2
    # B_u = 4000 raw x bf 2.0 = 8000 per user.
    # A: round(8000 x 1.5) = 12000.  B: round(8000 x 3.0) = 24000
    # (compounding B would give 8000 x 1.5 x 3.0 = 36000 for B alone).
    assert _service_counters(sid) == {
        "used": 36000, "lifetime": 36000, "users_usage": 36000}
    assert svc.get_link(sf, ra_id, sid)["used_traffic"] == 12000
    assert svc.get_link(sf, rb_id, sid)["used_traffic"] == 24000
    # the quota axis never sees any coefficient (qf = 1.0): raw bytes only
    assert _quota_total(pid_a) == 4000
    assert _quota_total(pid_b) == 4000
    # legacy billing axis: each reseller invoiced B_u exactly once
    with GetDB() as db:
        assert crud.get_admin(db, reseller_a).users_usage == 8000
        assert crud.get_admin(db, reseller_b).users_usage == 8000
        assert crud.get_user(db, user_a).used_traffic == 4000
        assert crud.get_user(db, user_b).used_traffic == 4000


def test_fold_failure_injection_service_counters_stay_zero(monkeypatch):
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    driver = _cumulative_driver(core_id)
    ch = _core_host(core_id, "wg-a")
    reseller = _make_admin(False)
    with GetDB() as db:
        rid = crud.get_admin(db, reseller).id
    service = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch}],
        admin_ids=[rid], usage_coefficient=2.0)
    sid = service["id"]
    _assign(reseller, _default_service())
    username, pid = _member_user(_token(reseller, False), core_id,
                                 "acct-f", sid)
    driver.backend_counters["acct-f"] = (500, 1500)  # 2000 raw bytes

    rt = _runtime()

    async def boom(*args, **kwargs):
        raise RuntimeError("injected journal failure")

    monkeypatch.setattr(rt.usage_journal, "append", boom)
    _run_fold()
    # the fold unit failed -> service/link counters receive NOTHING (R-DP4)
    assert _quota_total(pid) == 0
    assert _service_counters(sid) == {"used": 0, "lifetime": 0,
                                      "users_usage": 0}
    from app.platform import services as svc
    assert svc.get_link(rt.session_factory, rid, sid)["used_traffic"] == 0

    monkeypatch.undo()
    _run_fold()
    # bf = 1.0 in this test -> B_u = 2000; Δ = round(2000 x 2.0) = 4000,
    # landed exactly once after the retry
    assert _quota_total(pid) == 2000
    assert _service_counters(sid)["used"] == 4000
    assert svc.get_link(rt.session_factory, rid, sid)["used_traffic"] == 4000
    _run_fold()
    assert _service_counters(sid)["used"] == 4000, \
        "retried bytes double-counted into the service counters"


def test_subscription_link_stable_across_membership_change(monkeypatch):
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _cumulative_driver(core_id)
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a", "wg-b"])
    ch_a = _core_host(core_id, "wg-a")
    ch_b = _core_host(core_id, "wg-b")
    svc_a = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch_a}])
    svc_b = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch_b}])
    username = _create_user(sudo)
    rt = _runtime()
    pid = _platform_id(username)

    def _sub_url() -> str:
        r = _client.get(f"/api/user/{username}", headers=sudo)
        assert r.status_code == 200, r.text
        return r.json()["subscription_url"]

    def _links() -> list:
        links, _notes = asyncio.run(rt.portal.build_links(pid))
        return links

    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, username),
                              svc_a["id"], runtime=rt)
    url_before = _sub_url()
    links_before = _links()
    assert any("wg-a" in link for link in links_before), links_before

    with GetDB() as db:
        crud.set_user_service(db, crud.get_user(db, username),
                              svc_b["id"], runtime=rt)
    # §1.6 / spec §5.2: the link (URL + token) NEVER changes on a
    # membership edit — only the rendered config output does
    assert _sub_url() == url_before
    links_after = _links()
    assert links_after != links_before
    assert any("wg-b" in link for link in links_after), links_after
    assert not any("wg-a" in link for link in links_after), links_after


def test_admin_directory_and_reset_deleted_usage():
    sudo = _sudo()
    core_id = f"svc-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    ch = _core_host(core_id, "wg-a")
    reseller = _make_admin(False)
    with GetDB() as db:
        rid = crud.get_admin(db, reseller).id
    service = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch}], admin_ids=[rid])
    sid = service["id"]

    # the picker directory: numeric id <-> username for every admin
    r = _client.get("/api/zagros/services/admins", headers=sudo)
    assert r.status_code == 200, r.text
    entry = [a for a in r.json()["admins"] if a["username"] == reseller]
    assert entry and entry[0]["id"] == rid

    # reset-deleted-usage zeroes exactly that counter on the link
    from app.platform import services as svc
    sf = _runtime().session_factory
    svc.upsert_link(sf, rid, sid, {"deleted_users_usage": 777})
    r = _client.post(
        f"/api/zagros/services/{sid}/admins/{rid}/reset-deleted-usage",
        headers=sudo)
    assert r.status_code == 200, r.text
    assert r.json()["deleted_users_usage"] == 0
    assert svc.get_link(sf, rid, sid)["deleted_users_usage"] == 0
    r = _client.post(
        f"/api/zagros/services/{sid}/admins/999999/reset-deleted-usage",
        headers=sudo)
    assert r.status_code == 404
    assert r.json()["detail"] == "Admin service link not found"
