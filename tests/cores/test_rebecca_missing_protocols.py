"""Rebecca's 23 protocols — the ones Zagros lacked (item 8).

Rebecca (dashboard/src/utils/inbounds.ts ``Protocol``) lists 23:
vmess vless trojan shadowsocks hysteria masque ssh mtproto web
openvpn wireguard amneziawg sstp gre l2tp pptp ikev2 anyconnect
http mixed tunnel tun wireguard-xray.

Already covered before this item: everything except ``hysteria``
(Xray-native; sing-box/apernet hysteria2 is a different core),
``tunnel``/``tun``/``wireguard-xray`` (Xray service inbounds;
dokodemo-door was the tunnel predecessor) and ``web`` (Telegram WEB
proxy — needs a public domain + TCP 443 + ACME, not buildable on a
host without them; see CORES-LEDGER). ``mixed`` existed on sing-box;
the Xray service form is added for parity.

These tests pin: hysteria per-user registration/account/delivery,
and the studio translation of tunnel/tun/wireguard/mixed.
"""
from __future__ import annotations

import sys
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.xray import XrayDriver  # noqa: E402


def _driver(tmp_path=None):
    settings = {}
    if tmp_path is not None:
        settings["cert_dir"] = str(tmp_path)
    from tests.cores.test_xray_driver import FakeBackend
    return XrayDriver(settings, backend=FakeBackend(inbounds={}, hosts={}))


def test_hysteria_registered_per_user():
    assert "hysteria" in XrayDriver.metadata.protocols
    from app.models.proxy import HysteriaSettings, ProxyTypes
    from xray_api.types.account import HysteriaAccount
    assert ProxyTypes.Hysteria.value == "hysteria"
    assert ProxyTypes.Hysteria.settings_model is HysteriaSettings
    assert ProxyTypes.Hysteria.account_model is HysteriaAccount
    msg = HysteriaAccount(email="1.alice.hysteria",
                          password="s3cret").message
    assert msg.type == "xray.proxy.hysteria.account.Account"


def test_hysteria_credential_derivation():
    from app.platform.credentials import XRAY_FAMILY, derive
    assert "hysteria" in XRAY_FAMILY
    out = derive("00" * 16, "alice", "hysteria")
    assert set(out) == {"password"} and len(out["password"]) == 32


def test_hysteria_studio_translation(tmp_path):
    driver = _driver(tmp_path)
    native = driver._studio_entry_to_native({
        "tag": "hy-xray", "protocol": "hysteria", "port": 4431,
        "transport": "hysteria", "security": "tls",
        "sni": "hy.example.com",
    })
    assert native["protocol"] == "hysteria"
    assert native["settings"] == {"version": 2, "clients": []}
    stream = native["streamSettings"]
    assert stream["network"] == "hysteria"
    assert stream["security"] == "tls"
    assert stream["hysteriaSettings"]["version"] == 2


def test_hysteria_requires_tls_and_own_transport(tmp_path):
    driver = _driver(tmp_path)
    with pytest.raises(CoreError):
        driver._studio_entry_to_native({
            "tag": "x", "protocol": "hysteria", "port": 4431,
            "transport": "tcp", "security": "tls", "sni": "a.example.com"})
    with pytest.raises(CoreError):
        driver._studio_entry_to_native({
            "tag": "x", "protocol": "hysteria", "port": 4431,
            "transport": "hysteria", "security": "none"})


def test_hysteria_share_link():
    from app.subscription.v2ray import V2rayShareLink
    link = V2rayShareLink.hysteria(
        remark="HY", address="de.example.com", port=4431,
        password="p@ss", sni="hy.example.com", ais=True)
    assert link.startswith("hy2://p%40ss@de.example.com:4431?")
    assert "sni=hy.example.com" in link and "insecure=1" in link


def test_tunnel_translation_and_validation(tmp_path):
    driver = _driver(tmp_path)
    native = driver._studio_entry_to_native({
        "tag": "dns", "protocol": "tunnel", "port": 8054,
        "transport": "tcp", "security": "none",
        "rewrite_address": "1.1.1.1", "rewrite_port": 53,
        "port_map": "5353=8.8.8.8:53",
    })
    assert native["protocol"] == "tunnel"
    assert "streamSettings" not in native
    assert native["settings"]["rewriteAddress"] == "1.1.1.1"
    assert native["settings"]["portMap"] == {"5353": "8.8.8.8:53"}
    with pytest.raises(CoreError):
        driver._studio_entry_to_native({
            "tag": "x", "protocol": "tunnel", "port": 8054,
            "transport": "tcp", "security": "none"})


def test_tun_translation_no_listener(tmp_path):
    driver = _driver(tmp_path)
    native = driver._studio_entry_to_native({
        "tag": "tun0", "protocol": "tun",
        "transport": "tcp", "security": "none",
        "tun_name": "xraytest0", "tun_gateway": "10.200.0.1/24",
        "tun_dns": "1.1.1.1",
    })
    assert native["protocol"] == "tun"
    assert "port" not in native and "listen" not in native
    assert "streamSettings" not in native
    assert native["settings"]["gateway"] == ["10.200.0.1/24"]
    # system routing is never auto-captured by the wizard
    assert native["settings"]["autoSystemRoutingTable"] == []


def test_wireguard_xray_translation_and_key_persistence(tmp_path):
    import base64
    driver = _driver(tmp_path)
    peer_pub = base64.b64encode(bytes(range(32))).decode()
    entry = {
        "tag": "wgx", "protocol": "wireguard", "port": 51823,
        "transport": "tcp", "security": "none",
        "wg_peers": f"{peer_pub},10.201.0.2/32",
    }
    native = driver._studio_entry_to_native(dict(entry))
    assert native["protocol"] == "wireguard"
    secret1 = native["settings"]["secretKey"]
    assert len(base64.b64decode(secret1)) == 32
    assert native["settings"]["peers"] == [
        {"publicKey": peer_pub, "allowedIPs": ["10.201.0.2/32"]}]
    # re-apply keeps the same server key
    native2 = driver._studio_entry_to_native(dict(entry))
    assert native2["settings"]["secretKey"] == secret1
    with pytest.raises(CoreError):
        driver._studio_entry_to_native({
            "tag": "x", "protocol": "wireguard", "port": 51823,
            "transport": "tcp", "security": "none",
            "wg_peers": "not-a-key,10.0.0.2/32"})


def test_mixed_translation(tmp_path):
    driver = _driver(tmp_path)
    native = driver._studio_entry_to_native({
        "tag": "mx", "protocol": "mixed", "port": 1082,
        "transport": "tcp", "security": "none",
        "auth": "password", "username": "u", "password": "p",
    })
    assert native["settings"]["accounts"] == [{"user": "u", "pass": "p"}]
    assert "streamSettings" not in native
    with pytest.raises(CoreError):
        driver._studio_entry_to_native({
            "tag": "x", "protocol": "mixed", "port": 1082,
            "transport": "tcp", "security": "none", "auth": "password"})


def test_wizard_blueprint_lists_new_protocols():
    from app.studio.wizard import blueprint_for
    bp = blueprint_for("xray")
    ids = [p["id"] for p in bp["protocols"]]
    for proto in ("hysteria", "tunnel", "tun", "wireguard", "mixed"):
        assert proto in ids, proto
