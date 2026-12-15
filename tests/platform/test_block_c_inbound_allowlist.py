"""Block C — C-6: bug hunt §1 M4, READ half.

The legacy ``GET /api/inbounds`` returned ``xray.config.inbounds_by_protocol``
to ANY authenticated admin — the per-admin inbound allow-list (the
permission-matrix document's ``inbounds`` field) was never consulted,
so a restricted reseller could enumerate every inbound tag on the
panel, including ones they may not grant. The mirrored platform
surface (``GET /zagros/inbounds``) already filters; this gate pins
BOTH surfaces to the same contract.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402 — full app first (router pkg cycle)

_app_warm.app  # noqa: B018

from app.models.proxy import ProxyTypes  # noqa: E402
from app.routers import system as system_router  # noqa: E402


def _catalog():
    return {
        ProxyTypes.VLESS: [SimpleNamespace(tag="tag-a"),
                           SimpleNamespace(tag="tag-b")],
        ProxyTypes.Trojan: [SimpleNamespace(tag="tag-c")],
    }


def _admin(*, sudo: bool, inbounds=None, permissions_marker=True):
    permissions = None
    if permissions_marker:
        permissions = {"v": 1, "sections": {}, "inbounds": inbounds}
    return SimpleNamespace(is_sudo=sudo, permissions=permissions)


def _tags(result) -> set[str]:
    return {inbound.tag for rows in result.values() for inbound in rows}


def test_restricted_admin_sees_only_allowed_inbounds(monkeypatch):
    monkeypatch.setattr(system_router.xray.config, "inbounds_by_protocol",
                        _catalog())
    result = system_router.get_inbounds(
        admin=_admin(sudo=False, inbounds=["tag-a", "tag-c"]))
    assert _tags(result) == {"tag-a", "tag-c"}


def test_restricted_admin_with_empty_allowlist_sees_nothing(monkeypatch):
    monkeypatch.setattr(system_router.xray.config, "inbounds_by_protocol",
                        _catalog())
    result = system_router.get_inbounds(
        admin=_admin(sudo=False, inbounds=[]))
    assert _tags(result) == set()
    assert result == {}


def test_sudo_admin_sees_everything(monkeypatch):
    monkeypatch.setattr(system_router.xray.config, "inbounds_by_protocol",
                        _catalog())
    result = system_router.get_inbounds(
        admin=_admin(sudo=True, inbounds=["tag-a"]))
    assert _tags(result) == {"tag-a", "tag-b", "tag-c"}


def test_admin_without_permission_document_is_unrestricted(monkeypatch):
    monkeypatch.setattr(system_router.xray.config, "inbounds_by_protocol",
                        _catalog())
    result = system_router.get_inbounds(
        admin=_admin(sudo=False, permissions_marker=False))
    assert _tags(result) == {"tag-a", "tag-b", "tag-c"}


def test_admin_with_unrestricted_document_sees_everything(monkeypatch):
    monkeypatch.setattr(system_router.xray.config, "inbounds_by_protocol",
                        _catalog())
    result = system_router.get_inbounds(
        admin=_admin(sudo=False, inbounds=None))
    assert _tags(result) == {"tag-a", "tag-b", "tag-c"}


# --------------------------------------------------------------------- #
# mirrored platform surface — regression pin (already filtering)
# --------------------------------------------------------------------- #

def test_mirrored_zagros_inbounds_surface_filters(monkeypatch):
    from app.platform import admin_api, inbounds as inbounds_module

    class _Group:
        def __init__(self, core_id, tags):
            self._core_id = core_id
            self._tags = tags

        def as_dict(self):
            return {"core_id": self._core_id,
                    "inbounds": [{"tag": t} for t in self._tags]}

    async def _fake_catalog(runtime):
        return [_Group("xray", ["tag-a", "tag-b"]),
                _Group("singbox", ["tag-c"])]

    monkeypatch.setattr(inbounds_module, "catalog", _fake_catalog)
    result = asyncio.run(admin_api.unified_inbound_catalog(
        runtime=SimpleNamespace(),
        admin=_admin(sudo=False, inbounds=["tag-b"])))
    tags = {i["tag"] for g in result["groups"] for i in g["inbounds"]}
    assert tags == {"tag-b"}
    assert len(result["groups"]) == 1  # emptied groups are dropped
