"""describe_file resolution — the /sub/file/<token>/<core>/<tag> route.

Regression: a user holding TWO accounts in one core family (amneziawg +
wireguard) got a 404 for the second account's file because the lookup
returned after scanning only the FIRST account of the core. The named
tag must be resolved across every account of the core.
"""
from __future__ import annotations

import asyncio
import sys
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.cores.delivery import (  # noqa: E402
    ArtifactKind,
    DeliveryArtifact,
    DeliveryProfile,
    DeliverySection,
)
from app.cores.exceptions import CoreError  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from app.portal.models import PortalUserView  # noqa: E402
from app.portal.service import PortalService, SubscriptionContext  # noqa: E402
from app.portal.settings_store import InMemorySettingsStore  # noqa: E402


class _WgFamilyDriver:
    """One core family, one section per account protocol."""

    class _Meta:
        id = "wireguard"
        name = "WireGuard"

    metadata = _Meta()

    def __init__(self, broken_protocols=()):
        self._broken = set(broken_protocols)

    async def describe_delivery(self, account, context=None):
        if account.protocol in self._broken:
            raise CoreError("core is stopped")
        tag = {"amneziawg": "awg-game", "wireguard": "wg-game"}[
            account.protocol]
        return DeliveryProfile(
            core_id="wireguard",
            sections=[DeliverySection(
                protocol=account.protocol, title=tag, engine="wireguard",
                inbound_tag=tag,
                artifacts=[DeliveryArtifact(
                    kind=ArtifactKind.FILE, label="Config",
                    content=f"[Interface]\n# {tag}\n",
                    filename=f"ali-{tag}.conf",
                    mime="text/plain")])])


class _Provider:
    def __init__(self, driver):
        self._driver = driver

    async def get_subscription_context(self, user_id):
        user = PortalUserView(user_id=user_id, username="ali-game",
                              status="active")
        accounts = [
            # AWG sorts first — the order that used to shadow wg-game
            (self._driver, UserAccount(
                user_id=user_id, username="ali-game",
                account_id="1.ali-game.amneziawg", protocol="amneziawg")),
            (self._driver, UserAccount(
                user_id=user_id, username="ali-game",
                account_id="1.ali-game.wireguard", protocol="wireguard")),
        ]
        return SubscriptionContext(user=user, accounts=accounts)


def _service(driver) -> PortalService:
    return PortalService(_Provider(driver), InMemorySettingsStore())


def test_both_same_family_files_resolve():
    service = _service(_WgFamilyDriver())
    awg = asyncio.run(service.describe_file(1, "wireguard", "awg-game"))
    wg = asyncio.run(service.describe_file(1, "wireguard", "wg-game"))
    assert awg is not None and "awg-game" in awg[0]
    assert wg is not None and "wg-game" in wg[0]
    assert wg[1] == "ali-wg-game.conf"


def test_unknown_tag_is_none():
    service = _service(_WgFamilyDriver())
    assert asyncio.run(
        service.describe_file(1, "wireguard", "nope")) is None
    assert asyncio.run(
        service.describe_file(1, "openvpn", "wg-game")) is None


def test_broken_sibling_account_does_not_block():
    service = _service(_WgFamilyDriver(broken_protocols={"amneziawg"}))
    wg = asyncio.run(service.describe_file(1, "wireguard", "wg-game"))
    assert wg is not None and "wg-game" in wg[0]
