"""Block C — C-5: cross-core listener-claim enforcement (bug hunt §3 M5).

Before this block, ``listener_claims()`` fed display-only conflict
detection: two cores could be configured onto the same host port and
the failure surfaced only as a dead listener at start time. The
CoreManager now rejects a studio apply whose NEW claims collide with
another enabled core's claims (naming both owners, with rollback to
the previous document), and refuses to start a core whose claims
collide with a RUNNING core. Pre-existing collisions do not block
unrelated edits.
"""
from __future__ import annotations

import asyncio
import copy
import sys
import types as _types
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.cores import (  # noqa: E402
    BaseCoreDriver,
    ClientConfig,
    CoreManager,
    CoreMetadata,
    CoreState,
    CoreStateError,
    CoreStatus,
    EventBus,
    HealthStatus,
    ListenerCollisionError,
    UserAccount,
)
from app.cores.types import ListenerClaim  # noqa: E402


class ClaimDriver(BaseCoreDriver):
    """Driver whose listeners derive from its studio document."""

    metadata = CoreMetadata(id="claimdriver", name="ClaimDriver",
                            protocols=["vless"], capabilities=set())

    def __init__(self, core_id: str, settings: dict[str, Any] | None = None):
        super().__init__(settings)
        self.metadata = CoreMetadata(
            id=core_id, name=core_id, protocols=["vless"],
            capabilities=set())
        self.doc: dict[str, Any] = {"inbounds": []}
        self.running = False
        self.applied: list[dict[str, Any]] = []

    async def start(self) -> None:
        self.running = True

    async def stop(self) -> None:
        self.running = False

    async def status(self) -> CoreStatus:
        return CoreStatus(
            core_id=self.metadata.id,
            state=CoreState.RUNNING if self.running else CoreState.STOPPED,
            health=HealthStatus.HEALTHY, core_version="1.0")

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        yield "claim"

    async def create_account(self, account: UserAccount) -> None: pass
    async def update_account(self, account: UserAccount) -> None: pass
    async def delete_account(self, account_id: str) -> None: pass

    async def build_client_config(self, account, node=None) -> ClientConfig:
        return ClientConfig(core_id=self.metadata.id, protocol="vless",
                            engine="sing-box", payload={})

    def export_config_document(self) -> dict[str, Any]:
        return copy.deepcopy(self.doc)

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.doc = copy.deepcopy(document)
        self.applied.append(copy.deepcopy(document))

    async def listener_claims(self) -> list[ListenerClaim]:
        return [ListenerClaim(
            core_id=self.metadata.id,
            protocol=str(ib.get("protocol") or "vless"),
            transport=str(ib.get("transport") or "tcp"),
            address=str(ib.get("listen") or "0.0.0.0"),
            port=int(ib["port"]),
            label=str(ib.get("tag") or f"in-{ib['port']}"))
            for ib in self.doc.get("inbounds") or []]


class InMemoryStore:
    def __init__(self) -> None:
        self.data: dict[str, dict[str, Any]] = {}

    async def load(self) -> dict[str, dict[str, Any]]:
        return {k: dict(v) for k, v in self.data.items()}

    async def save_state(self, core_id: str, *, state: CoreState,
                         enabled: bool,
                         settings: dict[str, Any] | None = None) -> None:
        self.data[core_id] = {"state": state.value, "enabled": enabled,
                              "settings": settings or {}}

    async def remove(self, core_id: str) -> None:
        self.data.pop(core_id, None)


def _doc(tag: str, port: int, **kw) -> dict[str, Any]:
    inbound = {"tag": tag, "protocol": "vless", "port": port,
               "listen": "0.0.0.0", "transport": "tcp"}
    inbound.update(kw)
    return {"inbounds": [inbound]}


def _manager(*drivers: ClaimDriver, running: str | None = None) -> CoreManager:
    mgr = CoreManager(store=InMemoryStore(), bus=EventBus(),
                      builtin_core_ids=frozenset())
    for driver in drivers:
        state = (CoreState.RUNNING if driver.metadata.id == running
                 else CoreState.INSTALLED)
        driver.running = state is CoreState.RUNNING
        mgr.attach(driver.metadata.id, driver, enabled=True, state=state)
    return mgr


def test_claim_conflict_semantics():
    a = ListenerClaim(core_id="xray", protocol="vless", transport="tcp",
                      address="0.0.0.0", port=443, label="a")
    same = ListenerClaim(core_id="singbox", protocol="vless",
                         transport="TCP", address="203.0.113.5", port=443,
                         label="b")
    assert a.conflicts_with(same)  # wildcard overlaps a specific address
    assert not a.conflicts_with(same.model_copy(update={"transport": "udp"}))
    assert not a.conflicts_with(same.model_copy(update={"port": 8443}))
    specific = a.model_copy(update={"address": "192.0.2.1"})
    assert not specific.conflicts_with(same)  # two distinct specifics coexist


def test_apply_collision_rejected_named_and_rolled_back():
    async def main() -> None:
        a, b = ClaimDriver("corea"), ClaimDriver("coreb")
        mgr = _manager(a, b)
        await mgr.apply_studio_document("corea", _doc("a-main", 443))
        await mgr.apply_studio_document("coreb", _doc("b-main", 8443))
        with pytest.raises(ListenerCollisionError) as excinfo:
            await mgr.apply_studio_document("coreb", _doc("b-new", 443))
        message = str(excinfo.value)
        assert "coreb" in message and "b-new" in message
        assert "corea" in message and "a-main" in message
        # rollback: coreb still serves its previous document
        assert b.doc == _doc("b-main", 8443)
        assert a.doc == _doc("a-main", 443)

    asyncio.run(main())


def test_apply_non_colliding_document_passes():
    async def main() -> None:
        a, b = ClaimDriver("corea"), ClaimDriver("coreb")
        mgr = _manager(a, b)
        await mgr.apply_studio_document("corea", _doc("a-main", 443))
        await mgr.apply_studio_document(
            "coreb", _doc("b-udp", 443, transport="udp"))
        assert b.doc["inbounds"][0]["port"] == 443

    asyncio.run(main())


def test_preexisting_collision_does_not_block_unrelated_edit():
    async def main() -> None:
        a, b = ClaimDriver("corea"), ClaimDriver("coreb")
        mgr = _manager(a, b)
        # force a pre-existing collision directly (legacy state)
        a.doc = _doc("a-main", 443)
        b.doc = _doc("b-main", 443)
        # an edit that adds no new listener (rename only) must pass
        await mgr.apply_studio_document("coreb", _doc("b-renamed", 443))
        assert b.doc["inbounds"][0]["tag"] == "b-renamed"

    asyncio.run(main())


def test_start_core_collision_rejected():
    async def main() -> None:
        a, b = ClaimDriver("corea"), ClaimDriver("coreb")
        mgr = _manager(a, b, running="corea")
        a.doc = _doc("a-main", 443)
        b.doc = _doc("b-main", 443)
        with pytest.raises(CoreStateError) as excinfo:
            await mgr.start_core("coreb")
        message = str(excinfo.value)
        assert "corea" in message and "coreb" in message
        assert b.running is False

    asyncio.run(main())
