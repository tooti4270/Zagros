"""CRITICAL C3 (bug hunt §3) — WireGuard PostUp injection via account_id.

The driver renders each peer's ``account_id`` as an INI comment
(``# <account_id>``) immediately *before* the ``[Peer]`` header — i.e. the
comment text lands in the preceding ``[Interface]`` section. wg-quick
configs are INI where ``[Interface]`` keys such as ``PostUp`` are executed
by a shell **as root** on ``wg-quick up`` (this renderer itself emits
legitimate ``PostUp = iptables …`` NAT hooks). Nothing sanitised
``account_id``, so ``x\\nPostUp = <cmd> #`` in an account id planted an
attacker PostUp line in the interface section.

The comment is now flattened at the render chokepoint (``wgtool``):
control characters — CR/LF above all — can never reach the file, so a
comment can never become a config line.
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

from app.cores.drivers.wireguard.wgtool import DesiredPeer, render_interface  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.test_wireguard_driver import _driver  # noqa: E402

KEY = "A" * 43 + "="
PAYLOAD_ID = "42.x\nPostUp = touch /tmp/zg-pwned #"


def _interface_keys(config: str) -> list[str]:
    """Keys wg-quick would honour in the [Interface] section, in order."""
    keys, section = [], None
    for raw in config.splitlines():
        line = raw.strip()
        if line.startswith("["):
            section = line
            continue
        if section == "[Interface]" and "=" in line and not line.startswith("#"):
            keys.append(line.split("=", 1)[0].strip())
    return keys


def _postup_lines(config: str) -> list[str]:
    return [ln.strip() for ln in config.splitlines()
            if ln.strip().startswith("PostUp") and not ln.strip().startswith("#")]


def _render(comment: str, forward_nat: bool = False) -> str:
    return render_interface(
        private_key="PRIV", address="10.66.66.1/24", listen_port=51820,
        peers=[DesiredPeer(comment=comment, public_key=KEY,
                           allowed_ips=("10.66.66.2/32",),
                           preshared_key=None)],
        forward_nat=forward_nat)


# --------------------------------------------------------------------- #
# render level
# --------------------------------------------------------------------- #

def test_render_payload_cannot_inject_postup():
    config = _render(PAYLOAD_ID)
    assert "PostUp" not in _interface_keys(config), (
        "account_id injected a PostUp key into [Interface]")
    assert _postup_lines(config) == []
    # the comment survives as exactly one inert comment line
    comments = [ln for ln in config.splitlines() if ln.startswith("#")]
    assert len(comments) == 1


def test_render_crlf_and_control_chars_flattened():
    config = _render("a\rb\r\nc\nd\te\x00f")
    assert _postup_lines(config) == []
    for ln in config.splitlines():
        assert "\r" not in ln and "\x00" not in ln
    assert len([ln for ln in config.splitlines() if ln.startswith("#")]) == 1


def test_render_legit_comment_unchanged():
    config = _render("42.mallory")
    assert "# 42.mallory" in config.splitlines()


def test_render_forward_nat_hooks_still_intact():
    config = _render(PAYLOAD_ID, forward_nat=True)
    postups = _postup_lines(config)
    assert postups, "legitimate NAT hooks disappeared"
    assert all("iptables" in ln for ln in postups), (
        f"non-hook PostUp line present: {postups}")


# --------------------------------------------------------------------- #
# driver level: a malicious account_id reaching the applied config
# --------------------------------------------------------------------- #

def test_driver_applied_config_has_no_injected_postup():
    driver, backend = _driver()
    account = UserAccount(
        user_id=42, username="mallory", account_id=PAYLOAD_ID,
        protocol="wireguard", enabled=True, settings={})

    async def _run():
        await driver.start()
        await driver.create_account(account)

    asyncio.run(_run())
    applied = [cfg for member in backend.family
               for cfg in member.up_calls + member.synced]
    assert applied, "driver never applied an interface config"
    assert any(PAYLOAD_ID.split("\n")[0] in cfg for cfg in applied), (
        "the malicious account never reached an applied config")
    for config in applied:
        for ln in _postup_lines(config):
            assert "iptables" in ln, f"injected PostUp line applied: {ln}"
