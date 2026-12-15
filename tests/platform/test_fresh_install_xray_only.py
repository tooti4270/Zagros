"""Fresh-install ruling (operator decision, 11 Dec): ONLY Xray installed by default.

Other cores are installed on demand from the Cores tab catalog, which
must explain in Persian what each core is for and who needs it. When a
core is installed later, the fresh-install reconciler binds + delivers
it automatically (pinned in test_fresh_install.py).
"""
from __future__ import annotations

import asyncio
import re
from types import SimpleNamespace

from app.cores.manager import BUILTIN_CORE_IDS, CoreManager
from app.cores.registry import available_drivers, discover_builtin
from app.platform.core_guide import CORE_GUIDE, guide_for

_FA = re.compile(r"[؀-ۿ]")


class _EmptyStore:
    async def load(self):
        return {}

    async def save_state(self, *a, **kw):
        pass

    async def remove(self, *a, **kw):
        pass


def test_only_xray_is_builtin():
    assert BUILTIN_CORE_IDS == frozenset({"xray"})


def test_fresh_manager_boots_with_only_xray_installed():
    discover_builtin()
    manager = CoreManager(_EmptyStore())
    asyncio.run(manager.boot())
    assert manager.list_cores() == ["xray"]
    assert manager.is_enabled("xray")


def test_every_catalog_core_has_persian_guidance():
    discover_builtin()
    # Real catalog only: other tests register fake drivers in-process.
    from app.cores.registry import get_driver_class

    drivers = {cid: meta for cid, meta in available_drivers().items()
               if get_driver_class(cid).__module__.startswith(
                   "app.cores.drivers.")}
    assert set(drivers) == set(CORE_GUIDE), (
        "catalog cores without guidance: "
        f"{sorted(set(drivers) - set(CORE_GUIDE))}; "
        f"guide entries with no driver: {sorted(set(CORE_GUIDE) - set(drivers))}")
    for core_id in drivers:
        guide = guide_for(core_id)
        assert guide is not None
        for lang in ("fa", "en"):
            assert guide[lang]["purpose"].strip(), (core_id, lang)
            assert guide[lang]["audience"].strip(), (core_id, lang)
        assert _FA.search(guide["fa"]["purpose"]), core_id
        assert _FA.search(guide["fa"]["audience"]), core_id


def test_honest_caveats_stay_in_guidance():
    # Legacy/insecure and alpha cores must not be sold as ordinary.
    assert "ناامن" in CORE_GUIDE["pptp"]["fa"]["purpose"]
    assert "آلفا" in CORE_GUIDE["veilway"]["fa"]["purpose"]
    # Xray guidance tells a newcomer nothing else is required.
    assert "کافی است" in CORE_GUIDE["xray"]["fa"]["audience"]


def test_registry_endpoint_carries_guidance_and_installed_flag():
    from app.platform.admin_api import cores_registry

    discover_builtin()
    runtime = SimpleNamespace(
        core_manager=SimpleNamespace(list_cores=lambda: ["xray"]))
    out = asyncio.run(cores_registry(runtime=runtime))
    by_id = {entry["id"]: entry for entry in out["registry"]
             if entry["id"] in CORE_GUIDE}
    assert by_id["xray"]["installed"] is True
    others = [e for cid, e in by_id.items() if cid != "xray"]
    assert others and all(e["installed"] is False for e in others)
    assert all(e["guide"] and e["guide"]["fa"]["purpose"] for e in by_id.values())
