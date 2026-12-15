"""Block C — C-3: the Rebecca Hosts layer endpoints (/zagros/hosts/*).

The layer manages rhost identity + membership only: list with
read-through presentation and memberships, bind through the §4.1
funnel, disable (a content edit — members refresh), and a delete
guard that refuses while the rhost belongs to a service, naming it.
Presentation rows keep their existing per-core writers.
"""
from __future__ import annotations

import os
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgchost-"))
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", f"sqlite:///{_TMP}/legacy.db")
os.environ.setdefault("ZAGROS_DATABASE_URL", f"sqlite:///{_TMP}/platform.db")
os.environ.setdefault("ZAGROS_SECRET_KEY", "hosts-test-key-0123456789")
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
_TEST_PW = "pw-" + "hosts-1"


def _runtime():
    return _app_warm.app.state.zagros


def _uniq(prefix: str) -> str:
    global _counter
    _counter += 1
    return f"{prefix}{_counter}{uuid.uuid4().hex[:6]}"


def _make_admin(sudo: bool) -> str:
    name = _uniq("adm")
    with GetDB() as db:
        crud.create_admin(db, AdminCreate(
            username=name, password=_TEST_PW, is_sudo=sudo))
    return name


def _sudo() -> dict:
    name = _make_admin(True)
    return {"Authorization": f"Bearer {create_admin_token(name, is_sudo=True)}"}


def _core_host(core_id: str, tag: str) -> int:
    from app.persistence.models import CoreHostModel

    sf = _runtime().session_factory
    with sf() as s:
        row = CoreHostModel(core_id=core_id, inbound_tag=tag,
                            remark=f"host {tag}", address="203.0.113.10",
                            port=443, extras={})
        s.add(row)
        s.commit()
        return row.id


def test_hosts_layer_lifecycle():
    token = _sudo()
    core_id = f"hl-{uuid.uuid4().hex[:6]}"
    host_id = _core_host(core_id, "hl-tag")

    # the unwrapped presentation row appears as a bind candidate
    r = _client.get("/api/zagros/hosts/rhosts", headers=token)
    assert r.status_code == 200, r.text
    candidates = [c for c in r.json()["candidates"]
                  if c.get("core_host_id") == host_id]
    assert len(candidates) == 1

    # bind through the funnel
    r = _client.post("/api/zagros/hosts/rhosts/bind", headers=token,
                     json={"core_id": core_id, "core_host_id": host_id})
    assert r.status_code == 200, r.text
    rhost = r.json()
    assert rhost["inbound_tag"] == "hl-tag"
    assert rhost["address"] == "203.0.113.10"
    rhost_id = rhost["id"]

    # a service built on it shows up as a membership
    r = _client.post("/api/zagros/services", headers=token, json={
        "name": _uniq("svc"),
        "hosts": [{"core_id": core_id, "core_host_id": host_id}]})
    assert r.status_code == 201, r.text
    service = r.json()

    r = _client.get("/api/zagros/hosts/rhosts", headers=token)
    entry = next(v for v in r.json()["rhosts"] if v["id"] == rhost_id)
    assert [m["service_id"] for m in entry["memberships"]] == [service["id"]]
    assert entry["memberships"][0]["service_name"] == service["name"]

    # delete is refused while a member, naming the service
    r = _client.delete(f"/api/zagros/hosts/rhosts/{rhost_id}",
                       headers=token)
    assert r.status_code == 409, r.text
    assert service["name"] in r.json()["detail"]

    # disable is a content edit and sticks on the view
    r = _client.post(f"/api/zagros/hosts/rhosts/{rhost_id}/disabled",
                     headers=token, json={"disabled": True})
    assert r.status_code == 200, r.text
    assert r.json()["is_disabled"] is True

    # remove from the service, then delete succeeds
    r = _client.put(f"/api/zagros/services/{service['id']}", headers=token,
                    json={"name": service["name"], "hosts": []})
    assert r.status_code == 200, r.text
    r = _client.delete(f"/api/zagros/hosts/rhosts/{rhost_id}",
                       headers=token)
    assert r.status_code == 200, r.text
    r = _client.get("/api/zagros/hosts/rhosts", headers=token)
    assert all(v["id"] != rhost_id for v in r.json()["rhosts"])


def test_hosts_layer_mutations_require_sudo():
    name = _make_admin(False)
    token = {"Authorization": f"Bearer {create_admin_token(name, is_sudo=False)}"}
    r = _client.post("/api/zagros/hosts/rhosts/bind", headers=token,
                     json={"core_id": "xray", "core_host_id": 1})
    assert r.status_code == 403
    r = _client.delete("/api/zagros/hosts/rhosts/1", headers=token)
    assert r.status_code == 403
