"""Block C — C-7 node-join regression (C-guard #3).

When a node pairs/syncs, ``_add_node_hosts`` registers the node's
address as a presentation host on every inbound it will serve — legacy
ProxyHost rows for xray, core_hosts entries for the other cores. The
Rebecca layer (rhosts) reads presentation LIVE (§4.2 read-through), so
an rhost bound to a node-created row must show the node's address and
remark. This gate pins that agreement for both host stores.
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgcnode-"))
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", f"sqlite:///{_TMP}/legacy.db")
os.environ.setdefault("ZAGROS_DATABASE_URL", f"sqlite:///{_TMP}/platform.db")
os.environ.setdefault("ZAGROS_SECRET_KEY", "node-test-key-0123456789")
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

from app.db import GetDB  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.db.models import JWT as _JWTModel  # noqa: E402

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

NODE = SimpleNamespace(name="Node SE", address="198.51.100.23")


def _runtime():
    return _app_warm.app.state.zagros


def test_add_node_hosts_xray_legacy_and_rhost_agreement(monkeypatch):
    from app import xray as xray_module
    from app.db import crud
    from app.nodes import service as node_service
    from app.platform import services as svc

    runtime = _runtime()
    # the legacy xray config knows one inbound tag
    monkeypatch.setattr(xray_module.config, "inbounds_by_tag",
                        {"node-vless": {}})

    added = asyncio.run(node_service._add_node_hosts(runtime, NODE, ["xray"]))
    assert added == ["xray:node-vless"]

    with GetDB() as db:
        hosts = crud.get_hosts(db, "node-vless")
    node_hosts = [h for h in hosts if h.address == NODE.address]
    assert len(node_hosts) == 1
    assert "Node SE" in node_hosts[0].remark

    # the Rebecca layer reads the same row live
    rhost = svc.bind_rhost(runtime.session_factory, core_id="xray",
                           legacy_host_id=node_hosts[0].id)
    view = svc.rhost_view(runtime.session_factory, rhost)
    assert view["address"] == NODE.address
    assert "Node SE" in view["remark"]
    assert view["inbound_tag"] == "node-vless"
    assert view["dangling"] is False
    assert view["is_disabled"] is False

    # idempotent: a second join adds nothing new
    added_again = asyncio.run(
        node_service._add_node_hosts(runtime, NODE, ["xray"]))
    assert added_again == []


def test_add_node_hosts_other_core_and_rhost_agreement(monkeypatch):
    from app.nodes import service as node_service
    from app.persistence.models import CoreHostModel
    from app.platform import services as svc

    runtime = _runtime()

    async def _fake_master_document(rt, core_id):
        assert core_id == "singbox"
        return {"inbounds": [{"tag": "sb-node"}]}

    monkeypatch.setattr(node_service, "_master_document",
                        _fake_master_document)

    added = asyncio.run(
        node_service._add_node_hosts(runtime, NODE, ["singbox"]))
    assert added == ["singbox:sb-node"]

    grouped = asyncio.run(runtime.core_hosts.list_grouped("singbox"))
    entries = grouped.get("sb-node") or []
    assert any(e.address == NODE.address and e.remark == "Node SE"
               for e in entries)

    sf = runtime.session_factory
    with sf() as s:
        row = (s.query(CoreHostModel)
               .filter(CoreHostModel.core_id == "singbox",
                       CoreHostModel.inbound_tag == "sb-node",
                       CoreHostModel.address == NODE.address)
               .one())
        host_id = row.id
    rhost = svc.bind_rhost(sf, core_id="singbox", core_host_id=host_id)
    view = svc.rhost_view(sf, rhost)
    assert view["address"] == NODE.address
    assert view["remark"] == "Node SE"
    assert view["inbound_tag"] == "sb-node"
    assert view["dangling"] is False
