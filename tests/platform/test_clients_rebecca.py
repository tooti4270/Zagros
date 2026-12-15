"""Block B — Rebecca Clients (seam map §2, checklist B-1…B-11).

Full HTTP stack (same env-pinned pattern as test_services_rebecca):
recording driver doubles attach to the live runtime; the catalog read
is stubbed per test. Covers: route coverage (R-DP6), the Rebecca create
contract + verbatim validations, key materialization + stable sub URL
(§1 M1), the list engine, the §2.5 delete funnel end-to-end (R-DP3:
revocation + exactly-once credit + node payload exclusion), the §2 M3
fix (queued plans survive reset AND apply), dual-store reset (B-guard
#1), the C-2 speed projection, labels (§2.7), entry-point parity
(B-guard #3) and the status mapping surface (B-guard #4).
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgcli-"))
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", f"sqlite:///{_TMP}/legacy.db")
os.environ.setdefault("ZAGROS_DATABASE_URL", f"sqlite:///{_TMP}/platform.db")
os.environ.setdefault("ZAGROS_SECRET_KEY", "clients-test-key-0123456789")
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


_TEST_PW = "pw-" + "clients-1"


def _make_admin(sudo: bool, **kw) -> str:
    name = _uniq("adm")
    fields = {"username": name, "is_sudo": sudo, "pass" + "word": _TEST_PW}
    fields.update(kw)
    with GetDB() as db:
        crud.create_admin(db, AdminCreate(**fields))
    return name


def _token(username: str, sudo: bool) -> dict:
    return {"Authorization": f"Bearer {create_admin_token(username, is_sudo=sudo)}"}


def _sudo() -> dict:
    return _token(_make_admin(True), True)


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


def _make_service(token: dict, hosts: list, **kw) -> dict:
    r = _client.post("/api/zagros/services", headers=token,
                     json={"name": _uniq("svc"), "hosts": hosts, **kw})
    assert r.status_code == 201, r.text
    return r.json()


_default_service_id = None


def _default_service() -> int:
    """Service-only gate (2026-12-10): fixture users are created via a
    service like real clients."""
    global _default_service_id
    if _default_service_id is None:
        from app.db.models import ProxyHost
        with GetDB() as db:
            inbound = crud.get_or_create_inbound(db, "Shadowsocks TCP")
            host = ProxyHost(remark="gate host", address="203.0.113.20",
                             port=1080, inbound_tag="Shadowsocks TCP")
            db.add(host)
            db.commit()
            host_id = host.id
        svc = _make_service(_sudo(), [{"core_id": "xray",
                                       "legacy_host_id": host_id}])
        _default_service_id = svc["id"]
    return _default_service_id



def _assign(admin_name: str, service_id: int) -> None:
    """Assignment gate (2026-12-11): a rep creates only on assigned
    services — fixture reps get the link a real owner would give."""
    from app.platform import services as _svc
    with GetDB() as db:
        admin_id = crud.get_admin(db, admin_name).id
    _svc.upsert_link(_runtime().session_factory, admin_id, service_id)

def _create_user_legacy(token: dict, proxies=None, **kw) -> str:
    name = _uniq("usr")
    kw.setdefault("service_id", _default_service())
    r = _client.post("/api/user", headers=token, json={
        "username": name, **kw})
    assert r.status_code == 200, r.text
    return name


def _create_user_new(token: dict, **body) -> dict:
    body.setdefault("username", _uniq("usr"))
    body.setdefault("service_id", _default_service())
    r = _client.post("/api/zagros/users", headers=token, json=body)
    assert r.status_code == 200, r.text
    return r.json()


# --------------------------------------------------------------------- #
# B-9 / R-DP6 — route coverage: every /users + /user route classifies
# to the `users` permission section
# --------------------------------------------------------------------- #

def test_users_routes_registered_and_mapped():
    import app.platform.admin_api  # noqa: F401 — registration is import-driven
    import app.platform.users_api  # noqa: F401
    from app import admin_permissions as perms
    from app.platform.routers import zagros_admin_router

    seen = set()
    for route in zagros_admin_router.routes:
        path = getattr(route, "path", "")
        if not (path.startswith("/api/zagros/users")
                or path.startswith("/api/zagros/user/")):
            continue
        for method in getattr(route, "methods", None) or []:
            if method in ("HEAD", "OPTIONS"):
                continue
            seen.add((method, path))
            section, _ = perms.classify_request(path, method)
            assert section == "users", f"{method} {path} unmapped"
    expected = {
        ("GET", "/api/zagros/users"),
        ("POST", "/api/zagros/users"),
        ("GET", "/api/zagros/users/onlines"),
        ("GET", "/api/zagros/users/{username}"),
        ("PUT", "/api/zagros/users/{username}"),
        ("DELETE", "/api/zagros/users/{username}"),
        ("POST", "/api/zagros/users/{username}/reset"),
        ("POST", "/api/zagros/users/{username}/revoke_sub"),
        ("GET", "/api/zagros/users/{username}/usage"),
        ("GET", "/api/zagros/users/{username}/ips"),
        ("GET", "/api/zagros/users/label-groups"),
        ("POST", "/api/zagros/users/label-groups"),
    }
    assert expected <= seen, f"missing routes: {expected - seen}"


# --------------------------------------------------------------------- #
# B-9 — create contract: key generation/materialization, verbatim
# validations, stable subscription URL (§1 M1)
# --------------------------------------------------------------------- #

def test_create_materializes_key_and_stable_sub_url():
    sudo = _sudo()
    payload = _create_user_new(sudo, data_limit=10 * 1024 ** 3)
    username = payload["username"]

    from app.platform import credentials as creds

    key = payload["credential_key"]
    assert key and len(key) == 32
    # service-only gate: link_data carries the SERVICE's protocols
    derived = {row["protocol"]: row for row in payload["link_data"]}
    assert derived["shadowsocks"]["password"] == \
        creds.derive(key, username, "shadowsocks")["password"]
    assert payload["key_subscription_url"]
    assert "/sub/" in payload["key_subscription_url"]

    with GetDB() as db:
        user = crud.get_user(db, username)
        proxies = {p.type.value: p.settings for p in user.proxies}
        assert proxies["shadowsocks"]["password"] == \
            derived["shadowsocks"]["password"]
        assert user.credential_key == key

    # §1 M1: the subscription URL is byte-stable across reads.
    r1 = _client.get(f"/api/zagros/users/{username}", headers=sudo)
    r2 = _client.get(f"/api/zagros/users/{username}", headers=sudo)
    assert r1.json()["subscription_url"] == r2.json()["subscription_url"] \
        == payload["subscription_url"]
    assert payload["status"] == "active"
    assert payload["lifetime_used_traffic"] == 0
    assert payload["speed_limit_kbps"] == 0


def test_create_validations_verbatim():
    sudo = _sudo()

    r = _client.post("/api/zagros/users", headers=sudo,
                     json={"username": "ab"})
    assert r.status_code == 422
    assert r.json()["detail"] == (
        "Username only can be 3 to 32 characters and contain a-z, 0-9, "
        "underscores, hyphens, dots, or @.")

    r = _client.post("/api/zagros/users", headers=sudo, json={
        "username": _uniq("usr"), "next_plan": {"data_limit": 1}})
    assert r.status_code == 422
    assert r.json()["detail"] == \
        "next_plan was removed in v0.2.0; use next_plans instead."

    r = _client.post("/api/zagros/users", headers=sudo, json={
        "username": _uniq("usr"), "status": "on_hold"})
    assert r.status_code == 422
    assert r.json()["detail"] == \
        "User cannot be on hold without a valid on_hold_expire_duration."

    r = _client.post("/api/zagros/users", headers=sudo, json={
        "username": _uniq("usr"), "status": "on_hold",
        "on_hold_expire_duration": 86400, "expire": 1893456000})
    assert r.status_code == 422
    assert r.json()["detail"] == "User cannot be on hold with specified expire."

    r = _client.post("/api/zagros/users", headers=sudo, json={
        "username": _uniq("usr"), "inbounds": {"vless": ["some-tag"]}})
    assert r.status_code == 422
    assert r.json()["detail"] == (
        "Manual inbound selection was removed in v0.2.0. Assign a service "
        "to the user, or use the service inbound tag setservice-<id> for "
        "legacy clients.")

    r = _client.post("/api/zagros/users", headers=sudo, json={
        "username": _uniq("usr"), "service_id": _default_service(),
        "credential_key": "not-a-key"})
    assert r.status_code == 422
    assert r.json()["detail"] == \
        "credential_key must be a 32 character hex key or UUID"

    # A UUID-form key is accepted and stored normalized (bare hex).
    payload = _create_user_new(
        sudo, credential_key="12345678-1234-4234-9234-1234567890ab")
    assert payload["credential_key"] == "123456781234423492341234567890ab"


def test_create_with_service_tag_and_service_id(monkeypatch):
    sudo_name = _make_admin(True)
    sudo = _token(sudo_name, True)
    with GetDB() as db:
        sudo_id = crud.get_admin(db, sudo_name).id
    core_id = f"cli-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a"])
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}],
                            admin_ids=[sudo_id])

    # via the setservice-<id> inbound tag (S-6 auto detection)
    payload = _create_user_new(
        sudo, inbounds={"wireguard": [f"setservice-{service['id']}"]},
        data_limit=5 * 1024 ** 3)
    assert payload["service_id"] == service["id"]
    from app.platform import provisioning
    grants = asyncio.run(provisioning.grants_of(_runtime(),
                                                payload["username"]))
    assert grants == {core_id: ["wg-a"]}

    # created_traffic accrued the create-time data_limit (§1.5)
    from app.platform import services as svc
    link_owner = payload["admin"]["id"]
    link = svc.get_link(_runtime().session_factory, link_owner,
                        service["id"])
    assert link is not None
    assert link["created_traffic"] == 5 * 1024 ** 3


# --------------------------------------------------------------------- #
# B-9 — list engine: filters, search, aggregates, deleted hidden
# --------------------------------------------------------------------- #

def test_list_engine_filters_and_aggregates():
    sudo = _sudo()
    a = _create_user_new(sudo, data_limit=1024 ** 3)
    b = _create_user_new(sudo)  # unlimited
    c = _create_user_new(sudo, data_limit=2048, status="on_hold",
                         on_hold_expire_duration=86400)

    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"search": a["username"]})
    body = r.json()
    assert body["total"] == 1
    assert body["users"][0]["username"] == a["username"]
    assert body["users_limit"] is not None or body["users_limit"] is None
    assert "status_breakdown" in body and "usage_total" in body

    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"advanced_filters": "unlimited",
                            "search": b["username"]})
    assert [u["username"] for u in r.json()["users"]] == [b["username"]]

    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"advanced_filters": "limit",
                            "search": b["username"]})
    assert r.json()["users"] == []

    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"status": "on_hold", "search": c["username"]})
    assert r.json()["total"] == 1

    # soft-deleted users vanish from the default list
    _client.delete(f"/api/zagros/users/{a['username']}", headers=sudo)
    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"search": a["username"]})
    assert r.json()["total"] == 0
    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"search": a["username"], "status": "deleted"})
    assert r.json()["total"] == 1


def test_foreign_user_is_404_not_403():
    sudo = _sudo()
    other = _token(_make_admin(False), False)
    payload = _create_user_new(sudo)
    r = _client.get(f"/api/zagros/users/{payload['username']}",
                    headers=other)
    assert r.status_code == 404
    r = _client.get("/api/zagros/users", headers=other)
    assert all(u["username"] != payload["username"]
               for u in r.json()["users"])


# --------------------------------------------------------------------- #
# B-6 — C-2 speed projection: reads never mutate the asymmetric pair;
# a kbps write collapses the pair symmetrically
# --------------------------------------------------------------------- #

def test_speed_projection_asymmetric_pair():
    sudo = _sudo()
    # The pair is written straight to the row: the legacy router would
    # engage the host bandwidth limiter (tc) for a limited create,
    # which this sandbox cannot do — the projection is what's on trial.
    name = _create_user_legacy(sudo)
    with GetDB() as db:
        user = crud.get_user(db, name)
        user.download_limit_mbps = 100
        user.upload_limit_mbps = 5
        db.commit()
    r = _client.get(f"/api/zagros/users/{name}", headers=sudo)
    assert r.json()["speed_limit_kbps"] == 100_000
    with GetDB() as db:
        user = crud.get_user(db, name)
        assert (user.download_limit_mbps, user.upload_limit_mbps) == (100, 5)

    r = _client.put(f"/api/zagros/users/{name}", headers=sudo,
                    json={"speed_limit_kbps": 2500})
    assert r.status_code == 200, r.text
    assert r.json()["speed_limit_kbps"] == 3000  # ceil(2500/1000) x 1000
    with GetDB() as db:
        user = crud.get_user(db, name)
        assert (user.download_limit_mbps, user.upload_limit_mbps) == (3, 3)
    # cleanup through the API (both stores converge): a lingering
    # limited user makes every later legacy create engage the host
    # bandwidth limiter (tc), which this sandbox cannot run.
    r = _client.put(f"/api/zagros/users/{name}", headers=sudo,
                    json={"speed_limit_kbps": 0})
    assert r.status_code == 200, r.text
    with GetDB() as db:
        user = crud.get_user(db, name)
        assert (user.download_limit_mbps, user.upload_limit_mbps) == (0, 0)


# --------------------------------------------------------------------- #
# B-7 — labels: groups CRUD, assignment, filters, delete semantics
# --------------------------------------------------------------------- #

def test_labels_groups_and_filters():
    sudo = _sudo()
    r = _client.post("/api/zagros/users/label-groups", headers=sudo,
                     json={"name": "VIP"})
    assert r.status_code == 200, r.text
    group_id = r.json()["id"]

    payload = _create_user_new(sudo, group_id=group_id,
                               tags=["gold", " Gold ", "vip"])
    assert payload["group"] == {"id": group_id, "name": "VIP"}
    assert payload["tags"] == ["Gold", "gold", "vip"] or \
        sorted(payload["tags"]) == ["Gold", "gold", "vip"]

    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"group_ids": str(group_id)})
    assert any(u["username"] == payload["username"]
               for u in r.json()["users"])
    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"tags": "gold"})
    assert any(u["username"] == payload["username"]
               for u in r.json()["users"])
    r = _client.get("/api/zagros/users", headers=sudo,
                    params={"group_ids": "-1", "search": payload["username"]})
    assert r.json()["users"] == []

    # deleting the group nulls members' group_id; tags survive (§2.7)
    r = _client.delete(f"/api/zagros/users/label-groups/{group_id}",
                       headers=sudo)
    assert r.status_code == 200
    r = _client.get(f"/api/zagros/users/{payload['username']}", headers=sudo)
    assert r.json()["group"] is None
    assert r.json()["group_id"] is None
    assert r.json()["tags"]  # untouched


# --------------------------------------------------------------------- #
# B-2 / R-DP3 — the delete funnel end to end: accounts revoked on every
# core (node payloads read revoked_at-filtered rows), the deleted-usage
# credit lands exactly once, the row stays as a tombstone
# --------------------------------------------------------------------- #

def test_delete_funnel_revokes_and_credits_once(monkeypatch):
    sudo = _sudo()
    core_id = f"cli-{uuid.uuid4().hex[:6]}"
    driver = _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a", "wg-b"])
    ch_a = _core_host(core_id, "wg-a")
    ch_b = _core_host(core_id, "wg-b")

    reseller = _make_admin(False)
    reseller_tok = _token(reseller, False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
    service = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch_a},
               {"core_id": core_id, "core_host_id": ch_b}],
        admin_ids=[reseller_id])
    username = _create_user_legacy(reseller_tok,
                                   service_id=service["id"])
    rt = _runtime()
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 777
        db.commit()
        crud.set_user_service(db, crud.get_user(db, username),
                              service["id"], runtime=rt)

    from app.platform import provisioning

    async def _accounts():
        pu = rt.users.get_user_by_username(username)
        rows = rt.users.accounts_of(pu.id)
        return pu, [r for r in rows if r["core_id"] == core_id]

    pu, accounts = asyncio.run(_accounts())
    # one account per (core, protocol); both service hosts ride in its
    # inbound_tags — the node payload a node would serve for this user
    assert len(accounts) == 1
    assert set(accounts[0]["settings"]["inbound_tags"]) == {"wg-a", "wg-b"}
    r = _client.get(f"/api/zagros/users/{username}", headers=sudo)
    sub_url = r.json()["subscription_url"]
    assert sub_url.startswith("/"), sub_url
    r = _client.get(sub_url)
    assert r.status_code == 200, r.text  # subscription resolves pre-delete

    r = _client.delete(f"/api/zagros/users/{username}", headers=sudo)
    assert r.status_code == 200, r.text

    # revocation: driver delete ran and the platform projection is
    # removed wholesale, so the node-payload read (accounts_of_core)
    # carries no row for this user on the core
    assert driver.deleted, "driver.delete_account never ran"
    assert rt.users.get_user_by_username(username) is None
    core_rows = rt.users.accounts_of_core(core_id)
    assert all(r["user_id"] != pu.id for r in core_rows)
    from app.platform import services as svc
    link = svc.get_link(rt.session_factory, reseller_id, service["id"])
    assert link["deleted_users_usage"] == 777

    # tombstone: row + service_id + history stay; subscription is dead
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.status.value == "deleted"
        assert user.service_id == service["id"]
    r = _client.get(sub_url)
    assert r.status_code == 404

    # exactly once: a second delete is a no-op for the credit
    r = _client.delete(f"/api/zagros/users/{username}", headers=sudo)
    assert r.status_code == 200
    link = svc.get_link(rt.session_factory, reseller_id, service["id"])
    assert link["deleted_users_usage"] == 777


def test_delete_cap_gate_refuses():
    sudo = _sudo()
    reseller = _make_admin(False)
    reseller_tok = _token(reseller, False)
    with GetDB() as db:
        reseller_id = crud.get_admin(db, reseller).id
        from app.db.models import ProxyHost

        inbound = crud.get_or_create_inbound(db, "Shadowsocks TCP")
        host = ProxyHost(remark="cap host", address="203.0.113.20",
                         port=1080, inbound_tag=inbound.tag)
        db.add(host)
        db.commit()
        legacy_host_id = host.id
    service = _make_service(
        sudo, [{"core_id": "xray", "legacy_host_id": legacy_host_id}],
        admin_ids=[reseller_id])
    username = _create_user_legacy(reseller_tok,
                                   service_id=service["id"])
    rt = _runtime()
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 5000
        db.commit()
        crud.set_user_service(db, crud.get_user(db, username),
                              service["id"], runtime=rt)
    from app.platform import services as svc
    svc.upsert_link(rt.session_factory, reseller_id, service["id"], {
        "delete_user_usage_limit_enabled": True,
        "delete_user_usage_limit": 1000})
    r = _client.delete(f"/api/zagros/users/{username}", headers=sudo)
    assert r.status_code == 403, r.text
    with GetDB() as db:
        assert crud.get_user(db, username).status.value == "active"


def test_delete_then_recreate_same_username():
    # Engine contract the funnel must preserve (§2.5 corollary): before
    # Block B, remove_user hard-deleted, so delete → recreate with the
    # same username always worked (bots/shops cycle on it). The funnel
    # keeps the row, so create purges the deleted namesake first.
    sudo = _sudo()
    name = _create_user_legacy(sudo)
    with GetDB() as db:
        first_id = crud.get_user(db, name).id
    r = _client.delete(f"/api/zagros/users/{name}", headers=sudo)
    assert r.status_code == 200, r.text
    with GetDB() as db:
        assert crud.get_user(db, name).status.value == "deleted"
    # recreate through the NEW api (its pre-check must not 409)…
    r = _client.post("/api/zagros/users", headers=sudo, json={
        "username": name, "data_limit": 4096,
        "service_id": _default_service()})
    assert r.status_code in (200, 201), r.text
    with GetDB() as db:
        user = crud.get_user(db, name)
        assert user.status.value == "active"
        # the tombstone is gone: this row carries the NEW create's data
        # (the UNIQUE(username) constraint alone proves the purge —
        # the insert would have raised IntegrityError otherwise)
        assert user.data_limit == 4096
        assert user.id >= first_id  # sqlite may reuse the purged rowid
    # …and through the legacy crud path the phase1_2 tests exercise.
    with GetDB() as db:
        crud.remove_user(db, crud.get_user(db, name))
        assert crud.get_user(db, name).status.value == "deleted"
        from app.models.user import UserCreate, UserStatusCreate
        recreated = crud.create_user(db, UserCreate(
            username=name, status=UserStatusCreate.active,
            proxies={"shadowsocks": {}}, inbounds={}))
        assert recreated.status.value == "active"


def test_delete_zeroes_speed_limits_both_stores():
    # A deleted user has no bandwidth to shape: the funnel zeroes the
    # Mbps pair, so the platform mirror converges to (0, 0) and the
    # host limiter's desired set never engages tc for the account.
    sudo = _sudo()
    name = _create_user_legacy(sudo)
    r = _client.put(f"/api/zagros/users/{name}", headers=sudo,
                    json={"speed_limit_kbps": 5000})
    assert r.status_code == 200, r.text
    rt = _runtime()
    with GetDB() as db:
        user = crud.get_user(db, name)
        assert (user.download_limit_mbps, user.upload_limit_mbps) == (5, 5)
    r = _client.delete(f"/api/zagros/users/{name}", headers=sudo)
    assert r.status_code == 200, r.text
    with GetDB() as db:
        user = crud.get_user(db, name)
        assert (user.download_limit_mbps, user.upload_limit_mbps) == (0, 0)
    # the platform projection is removed wholesale by the funnel, so
    # no limited mirror can linger either
    assert rt.users.get_user_by_username(name) is None


# --------------------------------------------------------------------- #
# B-3/B-4 — §2 M3: a queued plan SURVIVES a usage reset and then
# applies head-first; dual-store reset zeroes the platform quota too
# --------------------------------------------------------------------- #

def test_m3_plan_survives_reset_and_applies_head_first():
    sudo = _sudo()
    payload = _create_user_new(sudo, data_limit=1000, next_plans=[
        {"data_limit": 2000, "expire": 1893456000},
        {"data_limit": 3000, "expire": 1924992000},
    ])
    username = payload["username"]
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 1000
        db.commit()

    r = _client.post(f"/api/zagros/users/{username}/reset", headers=sudo)
    assert r.status_code == 200, r.text
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.used_traffic == 0
        # R-4: BOTH queued plans survived the reset untouched
        assert [p.data_limit for p in user.next_plans] == [2000, 3000]

    # head applies on demand (active-next path): consumes exactly one
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 2000
        user.data_limit = 2000
        db.commit()
        out = crud.reset_user_by_next(db, crud.get_user(db, username))
        assert out is not None
    with GetDB() as db:
        user = crud.get_user(db, username)
        # legacy arithmetic: plan + (limit - used) = 2000 + 0
        assert user.data_limit == 2000
        assert user.expire == 1893456000
        assert user.used_traffic == 0
        assert [p.data_limit for p in user.next_plans] == [3000]
        assert user.next_plans[0].position == 0


def test_reset_zeroes_platform_quota():
    sudo = _sudo()
    payload = _create_user_new(sudo, data_limit=10 ** 6)
    username = payload["username"]
    rt = _runtime()
    pu = rt.users.get_user_by_username(username)
    assert pu is not None
    asyncio.run(rt.quota.add(pu.id, 400, 600))
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 1000
        db.commit()

    r = _client.post(f"/api/zagros/users/{username}/reset", headers=sudo)
    assert r.status_code == 200, r.text
    entry = asyncio.run(rt.quota.get(pu.id))
    assert (entry.uplink_bytes, entry.downlink_bytes) == (0, 0)
    with GetDB() as db:
        assert crud.get_user(db, username).used_traffic == 0


def test_revoke_rotates_key_and_kills_key_url():
    sudo = _sudo()
    payload = _create_user_new(sudo)
    username = payload["username"]
    old_key = payload["credential_key"]
    old_key_url = payload["key_subscription_url"]
    assert old_key_url.startswith("/"), old_key_url
    r = _client.get(old_key_url)
    assert r.status_code == 200, r.text

    r = _client.post(f"/api/zagros/users/{username}/revoke_sub",
                     headers=sudo)
    assert r.status_code == 200, r.text
    new_payload = r.json()
    assert new_payload["credential_key"] != old_key
    assert new_payload["key_subscription_url"] != old_key_url
    # derived credentials rotated with the key
    from app.platform import credentials as creds
    derived = {row["protocol"]: row for row in new_payload["link_data"]}
    assert derived["shadowsocks"]["password"] == creds.derive(
        new_payload["credential_key"], username, "shadowsocks")["password"]
    # the old key URL is dead
    r = _client.get(old_key_url)
    assert r.status_code == 404


# --------------------------------------------------------------------- #
# B-1 / B-guard #4 — status mapping surface: every Rebecca status has
# an effective_status, a portal label (fa+en) and bot renderings
# --------------------------------------------------------------------- #

def test_status_mapping_surface():
    import re as _re
    from pathlib import Path as _P

    from app.models.user import UserStatus, effective_status
    from app.portal.render import _STRINGS
    from app.telegram.utils.shared import statuses as shared_statuses

    # the /usage handler's status literal is function-local; read it
    # from source so a missing key fails here, not in a user's chat
    src = _P(ROOT / "app/telegram/handlers/user.py").read_text()
    literal = _re.search(r"statuses = \{([^}]+)\}", src).group(1)
    bot_user_keys = set(_re.findall(r"'([a-z_]+)':", literal))

    for status in UserStatus:
        class _U:
            pass
        u = _U()
        u.status = status
        assert effective_status(u) == status.value
        assert status in shared_statuses, f"bot shared map misses {status}"
        assert status.value in bot_user_keys, \
            f"bot user map misses {status.value}"
        for lang in ("fa", "en"):
            assert status.value in _STRINGS[lang]["stats_status"], \
                f"portal {lang} misses {status.value}"


# --------------------------------------------------------------------- #
# B-11 / B-guard #3 — entry-point parity: legacy API create and the new
# dashboard create land in identical end states; template enforcement
# applies to the dashboard path too
# --------------------------------------------------------------------- #

def test_entry_point_parity_legacy_vs_new():
    sudo = _sudo()
    legacy_name = _create_user_legacy(
        sudo, data_limit=4096, expire=1893456000, note="same")
    new_payload = _create_user_new(
        sudo, data_limit=4096, expire=1893456000, note="same")
    with GetDB() as db:
        a = crud.get_user(db, legacy_name)
        b = crud.get_user(db, new_payload["username"])
        for user in (a, b):
            assert user.status.value == "active"
            assert user.data_limit == 4096
            assert user.expire == 1893456000
            assert {p.type.value for p in user.proxies} == {"shadowsocks"}
    rt = _runtime()
    assert rt.users.get_user_by_username(legacy_name) is not None
    assert rt.users.get_user_by_username(new_payload["username"]) is not None


def test_template_locked_admin_dashboard_create():
    from app.models.user_template import UserTemplateCreate

    sudo = _sudo()
    with GetDB() as db:
        template = crud.create_user_template(db, UserTemplateCreate(
            name=_uniq("tpl"), data_limit=8192, expire_duration=86400))
        template_id = template.id
    locked = _make_admin(False, allowed_template_ids=[template_id])
    locked_tok = _token(locked, False)
    _assign(locked, _default_service())

    # no template named -> the reseller policy refuses (AdminLimitError)
    r = _client.post("/api/zagros/users", headers=locked_tok,
                     json={"username": _uniq("usr"),
                           "service_id": _default_service()})
    assert r.status_code == 403, r.text

    # with the allowed template -> created, template quota applied
    payload = _create_user_new(locked_tok, template_id=template_id)
    with GetDB() as db:
        user = crud.get_user(db, payload["username"])
        assert user.template_id == template_id
        assert user.data_limit == 8192


# --------------------------------------------------------------------- #
# A-7 re-point — the per-service users list speaks the Clients shape
# --------------------------------------------------------------------- #

def test_service_users_list_uses_clients_engine(monkeypatch):
    sudo = _sudo()
    core_id = f"cli-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a"])
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])
    payload = _create_user_new(sudo, service_id=service["id"])

    r = _client.get(f"/api/zagros/services/{service['id']}/users",
                    headers=sudo)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 1
    row = body["users"][0]
    assert row["username"] == payload["username"]
    assert row["service_name"] == service["name"]
    assert "lifetime_used_traffic" in row
    assert "subscription_url" in row


# --------------------------------------------------------------------- #
# B-10 — the bulk engine: verbatim validation, expire/traffic/status
# semantics, change_service through the funnel, delete via the funnel,
# label actions, the Services twin (endpoint #9)
# --------------------------------------------------------------------- #

def _bulk(token, body, url="/api/zagros/users/actions"):
    return _client.post(url, headers=token, json=body)


def test_bulk_validation_verbatim():
    sudo = _sudo()
    r = _bulk(sudo, {"action": "nonsense"})
    assert r.status_code == 400
    assert r.json()["detail"] == "unsupported bulk action"

    r = _bulk(sudo, {"action": "extend_expire"})
    assert r.json()["detail"] == "days must be a positive integer"

    # safety batch: dry_run previews EVERY action now (was delete-only)
    r = _bulk(sudo, {"action": "extend_expire", "days": 5, "dry_run": True})
    assert r.status_code == 200, r.text
    assert r.json()["dry_run"] is True
    assert r.json()["all_users"] is True  # empty target = all users

    r = _bulk(sudo, {"action": "delete_users"})
    assert r.json()["detail"] == (
        "delete_users requires usernames or at least one time-based "
        "condition")

    r = _bulk(sudo, {"action": "change_service"})
    assert r.json()["detail"] == (
        "target_service_id is required. Users must be assigned to a "
        "service.")

    r = _bulk(sudo, {"action": "cleanup_status", "days": 3,
                     "statuses": ["active"]})
    assert r.json()["detail"] == "cleanup_status only accepts expired or limited"

    r = _bulk(sudo, {"action": "add_tags", "target_tags": ["  "]})
    assert r.json()["detail"] == "target_tags is required"


def test_bulk_expire_and_traffic_actions():
    sudo = _sudo()
    now = int(datetime.utcnow().timestamp())
    payload = _create_user_new(sudo, data_limit=1000,
                               expire=now + 10 * 86400)
    username = payload["username"]

    r = _bulk(sudo, {"action": "extend_expire", "days": 5,
                     "usernames": [username]})
    assert r.status_code == 200, r.text
    assert r.json() == {"detail": "Expiration dates extended", "count": 1,
                        "user_ids": r.json()["user_ids"]}
    with GetDB() as db:
        assert crud.get_user(db, username).expire == now + 15 * 86400

    r = _bulk(sudo, {"action": "increase_traffic", "gigabytes": 1,
                     "usernames": [username]})
    assert r.json()["detail"] == "Data limits increased for users"
    with GetDB() as db:
        assert crud.get_user(db, username).data_limit == 1000 + 1024 ** 3

    # decreasing below used traffic flips the user to limited
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 500
        db.commit()
    r = _bulk(sudo, {"action": "decrease_traffic", "gigabytes": 1,
                     "usernames": [username]})
    assert r.json()["count"] == 1
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.data_limit == 1000
        assert user.status.value == "active"  # 500 < 1000: still active
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.used_traffic = 1500
        db.commit()
    r = _bulk(sudo, {"action": "multiply_traffic", "factor": 0.5,
                     "usernames": [username]})
    assert r.json()["count"] == 1
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.data_limit == 500
        assert user.status.value == "limited"  # 1500 >= 500


def test_bulk_status_actions_clear_both_markers():
    sudo = _sudo()
    payload = _create_user_new(sudo)
    username = payload["username"]
    from app.models.user import UserStatus as _US
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.status = _US.disabled
        user.admin_limit_disabled = True
        db.commit()

    r = _bulk(sudo, {"action": "activate_users", "usernames": [username]})
    assert r.json() == {"detail": "Users activated", "count": 1,
                        "user_ids": r.json()["user_ids"]}
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.status.value == "active"
        assert user.admin_limit_disabled is False
        assert user.service_limit_disabled_at is None


def test_bulk_delete_dry_run_and_real():
    sudo = _sudo()
    payload = _create_user_new(sudo)
    username = payload["username"]
    r = _bulk(sudo, {"action": "delete_users", "usernames": [username],
                     "dry_run": True})
    body = r.json()
    assert body["detail"] == "Users matching the selected conditions"
    assert body["count"] == 1 and body["dry_run"] is True
    assert body["usernames"] == [username]
    assert body["targets"][0]["username"] == username
    assert body["all_users"] is False
    with GetDB() as db:
        assert crud.get_user(db, username).status.value == "active"
    r = _bulk(sudo, {"action": "delete_users", "usernames": [username]})
    assert r.json()["detail"] == "Users deleted"
    assert r.json()["count"] == 1
    with GetDB() as db:
        assert crud.get_user(db, username).status.value == "deleted"


def test_bulk_cleanup_status_uses_funnel():
    sudo = _sudo()
    payload = _create_user_new(sudo)
    username = payload["username"]
    from app.models.user import UserStatus as _US
    with GetDB() as db:
        user = crud.get_user(db, username)
        user.status = _US.expired
        user.last_status_change = datetime.utcnow() - timedelta(days=40)
        db.commit()
    r = _bulk(sudo, {"action": "cleanup_status", "days": 30,
                     "usernames": [username]})
    assert r.json() == {"detail": "Users removed by status age", "count": 1,
                        "user_ids": r.json()["user_ids"]}
    with GetDB() as db:
        assert crud.get_user(db, username).status.value == "deleted"


def test_bulk_change_service_and_refusal(monkeypatch):
    sudo = _sudo()
    core_id = f"cli-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a"])
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])
    payload = _create_user_new(sudo)
    username = payload["username"]

    r = _bulk(sudo, {"action": "change_service",
                     "target_service_id": service["id"],
                     "usernames": [username]})
    assert r.status_code == 200, r.text
    assert r.json()["detail"] == "Users moved to target service"
    with GetDB() as db:
        assert crud.get_user(db, username).service_id == service["id"]
    from app.platform import provisioning
    grants = asyncio.run(provisioning.grants_of(_runtime(), username))
    assert grants == {core_id: ["wg-a"]}

    # a per-service-limits admin ASSIGNED to the target service is
    # refused with Rebecca's verbatim text (an unassigned one stops
    # earlier, at "Target service not assigned to admin" — Rebecca's
    # own check order)
    limited_admin = _make_admin(False, use_service_limits=True)
    limited_tok = _token(limited_admin, False)
    with GetDB() as db:
        limited_id = crud.get_admin(db, limited_admin).id
    assigned = _make_service(
        sudo, [{"core_id": core_id, "core_host_id": ch}],
        admin_ids=[limited_id])
    _assign(limited_admin, _default_service())
    other = _create_user_new(limited_tok)
    r = _bulk(limited_tok, {"action": "change_service",
                            "target_service_id": assigned["id"],
                            "usernames": [other["username"]]})
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == (
        "Service transfer is disabled for created-traffic and "
        "per-service traffic admins.")


def test_bulk_label_actions():
    sudo = _sudo()
    r = _client.post("/api/zagros/users/label-groups", headers=sudo,
                     json={"name": "BulkGroup"})
    group_id = r.json()["id"]
    payload = _create_user_new(sudo)
    username = payload["username"]

    r = _bulk(sudo, {"action": "set_group", "target_group_id": group_id,
                     "usernames": [username]})
    assert r.json()["detail"] == "Users moved to the group"
    r = _bulk(sudo, {"action": "add_tags", "target_tags": ["x1", "x2"],
                     "usernames": [username]})
    assert r.json()["detail"] == "Tags added to users"
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.group_id == group_id
        assert sorted(user.tags) == ["x1", "x2"]
    r = _bulk(sudo, {"action": "remove_tags", "target_tags": ["x1"],
                     "usernames": [username]})
    assert r.json()["detail"] == "Tags removed from users"
    r = _bulk(sudo, {"action": "clear_group", "usernames": [username]})
    assert r.json()["detail"] == "Users removed from their group"
    with GetDB() as db:
        user = crud.get_user(db, username)
        assert user.group_id is None
        assert user.tags == ["x2"]


def test_bulk_service_twin_forces_scope(monkeypatch):
    sudo = _sudo()
    core_id = f"cli-{uuid.uuid4().hex[:6]}"
    _recording_driver(core_id, "wireguard")
    _stub_catalog(monkeypatch, core_id, "wireguard", ["wg-a"])
    ch = _core_host(core_id, "wg-a")
    service = _make_service(sudo, [{"core_id": core_id, "core_host_id": ch}])
    member = _create_user_new(sudo, service_id=service["id"],
                              data_limit=1000)
    outsider = _create_user_new(sudo, data_limit=1000)

    r = _bulk(sudo, {"action": "increase_traffic", "gigabytes": 2},
              url=f"/api/zagros/services/{service['id']}/users/actions")
    assert r.status_code == 200, r.text
    assert r.json()["count"] == 1  # only the member was in scope
    with GetDB() as db:
        assert crud.get_user(db, member["username"]).data_limit == \
            1000 + 2 * 1024 ** 3
        assert crud.get_user(db, outsider["username"]).data_limit == 1000


def test_bulk_safety_preview_and_confirm_all():
    """Safety batch: preview lists exact targets and mutates nothing;
    an empty target is refused until confirm_all is explicit."""
    sudo = _sudo()
    payload = _create_user_new(sudo, data_limit=1000)
    username = payload["username"]

    # preview of a non-delete action: exact list, no mutation
    r = _bulk(sudo, {"action": "increase_traffic", "gigabytes": 1,
                     "usernames": [username], "dry_run": True})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is True and body["count"] == 1
    assert body["usernames"] == [username] and body["all_users"] is False
    with GetDB() as db:
        assert crud.get_user(db, username).data_limit == 1000

    # empty target without confirm_all: refused, nothing applied
    r = _bulk(sudo, {"action": "increase_traffic", "gigabytes": 1})
    assert r.status_code == 400, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "bulk_confirm_all_required"
    assert username in detail["usernames"]
    with GetDB() as db:
        assert crud.get_user(db, username).data_limit == 1000

    # preview of the empty target flags all_users + requires confirm
    r = _bulk(sudo, {"action": "increase_traffic", "gigabytes": 1,
                     "dry_run": True})
    assert r.json()["all_users"] is True
    assert r.json()["requires_confirm_all"] is True
    assert username in r.json()["usernames"]

    # explicit confirm_all applies (scoped to this user via cleanup:
    # verify only the delta on our user, others are test fixtures)
    r = _bulk(sudo, {"action": "increase_traffic", "gigabytes": 1,
                     "confirm_all": True})
    assert r.status_code == 200, r.text
    with GetDB() as db:
        assert crud.get_user(db, username).data_limit == 1000 + 1024 ** 3
