"""VLESS Encryption (mlkem768x25519plus) + XDRIVE transport wiring.

Pins: string grammar + client derivation, wizard quality knobs,
studio bridge translation (auto-generated keys kept across re-apply,
XDRIVE validation, upstream refusals), catalog derivation, delivery
links (encryption= / type=xdrive extra=+xdrive=), legacy v2ray link +
Xray JSON, clash-meta encryption/xdrive-opts, sing-box honest skip,
hostengine re-emission, listener claims (XDRIVE opens no socket).
"""
from __future__ import annotations

import asyncio
import json
import sys
import types as _types
import urllib.parse
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg
sys.path.insert(0, str(ROOT))

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.xray import XrayDriver  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.test_xray_driver import FakeBackend  # noqa: E402

# `xray vlessenc` X25519 pair shape (throwaway test keys).
DEC = "mlkem768x25519plus.native.600s.aN4Dovo8NW3coSO64JCecJmuA0G3rc-Lj3w0XnO9hlM"
ENC = "mlkem768x25519plus.native.0rtt.eNW36mmcdIPli3og90BDrK-rHF8ioQYdWK7BqnkN_Qo"

XDRIVE_SETTINGS = {
    "service": "s3",
    "remoteFolder": "xdrive/tunnel1",
    "secrets": ["AKIDEXAMPLE", "secret-key"],
    "s3": {"endpoint": "https://s3.example.com", "region": "us-east-1",
           "bucket": "my-bucket", "pathStyle": True},
    "eagerWindowMs": 10000,
}

INBOUNDS: dict[str, dict[str, Any]] = {
    "VLESS_ENC": {
        "protocol": "vless", "network": "tcp", "tls": "none",
        "header_type": "", "port": 18451, "sni": [],
        "vless_encryption": ENC,
    },
    "VLESS_XDRIVE": {
        "protocol": "vless", "network": "xdrive", "tls": "none",
        "header_type": "", "port": 18452, "sni": [],
        "vless_encryption": ENC, "xdrive": XDRIVE_SETTINGS,
    },
}
HOSTS: dict[str, list[dict[str, Any]]] = {
    tag: [{"remark": tag, "address": ["de.example.com"],
           "port": info["port"], "sni": [], "host": [], "path": None,
           "alpn": "", "fingerprint": "", "tls": None}]
    for tag, info in INBOUNDS.items()
}


def _driver(settings=None, inbounds=None):
    backend = FakeBackend(inbounds=inbounds or INBOUNDS, hosts=HOSTS)
    return XrayDriver(settings or {}, backend=backend), backend


def _account(**settings) -> UserAccount:
    settings.setdefault("id", "bf000d23-0752-40b4-affe-68f7707a9661")
    return UserAccount(user_id=1, username="alice",
                       account_id="1.alice.vless", protocol="vless",
                       settings=settings)


# --------------------------------------------------------------------- #
# string grammar
# --------------------------------------------------------------------- #

def test_client_string_derives_from_x25519_decryption():
    from app.xray.vlessenc import client_encryption_from_decryption

    # the derived public key must match the vlessenc pair exactly
    assert client_encryption_from_decryption(DEC) == ENC


def test_decryption_grammar_rejects_bad_strings():
    from app.xray.vlessenc import VlessEncError, parse_decryption

    for bad in ("none", "", "mlkem768x25519plus.native.0rtt.abc",
                "mlkem768x25519plus.bogus.600s." + "A" * 43,
                "mlkem768x25519plus.native.0s." + "A" * 43,
                "mlkem768x25519plus.native.600s.not!base64",
                "mlkem768x25519plus.native.600s.AAAA"):
        try:
            parse_decryption(bad)
        except VlessEncError:
            continue
        raise AssertionError(f"accepted bad decryption {bad!r}")
    parsed = parse_decryption(
        "mlkem768x25519plus.random.300s.100-111-1111." + "A" * 43)
    assert parsed["mode"] == "random"
    assert parsed["padding"] == ["100-111-1111"]


def test_xdrive_settings_validation():
    from app.xray.vlessenc import VlessEncError, validate_xdrive_settings

    assert validate_xdrive_settings(XDRIVE_SETTINGS)["service"] == "s3"
    for bad in (
        {"service": "bogus"},
        {"service": "google-drive", "remoteFolder": "x",
         "secrets": ["a", "b"]},
        {"service": "google-drive", "secrets": ["a", "b", "c"]},
        {"service": "s3", "remoteFolder": "../escape",
         "secrets": ["a", "b"],
         "s3": {"endpoint": "https://x", "bucket": "b"}},
        {"service": "s3", "remoteFolder": "p", "secrets": ["a"],
         "s3": {"endpoint": "https://x", "bucket": "b"}},
        {"service": "template", "template": {"put": {"url": "https://x"}}},
        {"service": "local"},
        {"service": "local", "remoteFolder": "/tmp/x",
         "concurrency": 9999},
        {"service": "local", "remoteFolder": "/tmp/x",
         "pollIntervalMs": 500, "maxPollIntervalMs": 100},
    ):
        try:
            validate_xdrive_settings(bad)
        except VlessEncError:
            continue
        raise AssertionError(f"accepted bad xdrive settings {bad}")


# --------------------------------------------------------------------- #
# wizard blueprint
# --------------------------------------------------------------------- #

def test_wizard_blueprint_vless_encryption_and_xdrive_knobs():
    from app.studio.wizard import blueprint_for

    protocols = {p["id"]: p for p in blueprint_for("xray")["protocols"]}
    vless = protocols["vless"]
    transports = {t["id"]: t for t in vless["transports"]}
    assert "xdrive" in transports
    # encryption knob on every ordinary cell, advanced collapsed
    tcp_none = next(s for s in transports["tcp"]["securities"]
                    if s["id"] == "none")
    fields = {f["key"]: f for f in tcp_none["fields"]}
    assert fields["vless_encryption"]["options"] == [
        "none", "native", "xorpub", "random"]
    assert "NOT anti-filtering" in fields["vless_encryption"]["help"]
    assert "leaks" in fields["vless_encryption"]["help"]
    for advanced in ("vless_encryption_ticket", "vless_decryption",
                     "vless_encryption_client"):
        assert fields[advanced].get("section") == "advanced"
    # xdrive cell: service knob visible, tuning advanced, encryption
    # mandatory (no none option), single none security
    xdrive = transports["xdrive"]
    assert [s["id"] for s in xdrive["securities"]] == ["none"]
    xfields = {f["key"]: f for f in xdrive["securities"][0]["fields"]}
    assert xfields["xdrive_service"]["options"] == [
        "google-drive", "s3", "template", "local"]
    assert xfields["vless_encryption"]["options"] == [
        "native", "xorpub", "random"]
    for advanced in ("xdrive_template", "xdrive_segment_bytes",
                     "xdrive_eager_window_ms", "xdrive_concurrency"):
        assert xfields[advanced].get("section") == "advanced"
    # other protocols do not offer it
    vmess_transports = {t["id"] for t in protocols["vmess"]["transports"]}
    assert "xdrive" not in vmess_transports


# --------------------------------------------------------------------- #
# studio bridge
# --------------------------------------------------------------------- #

def _entry(**over):
    entry = {
        "tag": "vless-enc", "protocol": "vless", "port": 18451,
        "transport": "tcp", "security": "none",
    }
    entry.update(over)
    return entry


def test_studio_bridge_encryption_auto_keys_kept_across_reapply(tmp_path):
    driver, _ = _driver({"cert_dir": str(tmp_path)})
    native = driver._studio_entry_to_native(
        _entry(vless_encryption="xorpub"))
    decryption = native["settings"]["decryption"]
    assert decryption.startswith("mlkem768x25519plus.xorpub.600s.")
    # re-apply (edit) reuses the same key — links must not break
    again = driver._studio_entry_to_native(
        _entry(vless_encryption="xorpub", port=18453))
    assert again["settings"]["decryption"] == decryption
    # mode change re-wraps the same key
    random_mode = driver._studio_entry_to_native(
        _entry(vless_encryption="random", vless_encryption_ticket=300))
    assert random_mode["settings"]["decryption"] == (
        "mlkem768x25519plus.random.300s." + decryption.rsplit(".", 1)[1])
    # off = classic none
    off = driver._studio_entry_to_native(_entry())
    assert off["settings"]["decryption"] == "none"


def test_studio_bridge_pasted_decryption_validated(tmp_path):
    driver, _ = _driver({"cert_dir": str(tmp_path)})
    native = driver._studio_entry_to_native(_entry(
        vless_encryption="native", vless_decryption=DEC))
    assert native["settings"]["decryption"] == DEC
    for over in (
        {"vless_encryption": "random", "vless_decryption": DEC},
        {"vless_encryption": "native", "vless_decryption": "bogus"},
        {"vless_encryption": "bogus"},
        {"vless_encryption": "native", "vless_encryption_ticket": 0},
        {"protocol": "vmess", "vless_encryption": "native"},
    ):
        try:
            driver._studio_entry_to_native(_entry(**over))
        except CoreError:
            continue
        raise AssertionError(f"accepted bad entry {over}")


def _xdrive_entry(**over):
    entry = {
        "tag": "vless-xdrive", "protocol": "vless", "port": 18452,
        "transport": "xdrive", "security": "none",
        "vless_encryption": "native",
        "xdrive_service": "s3",
        "xdrive_remote_folder": "xdrive/tunnel1",
        "xdrive_secret1": "AKIDEXAMPLE",
        "xdrive_secret2": "secret-key",
        "xdrive_s3_endpoint": "https://s3.example.com",
        "xdrive_s3_bucket": "my-bucket",
        "xdrive_eager_window_ms": 10000,
    }
    entry.update(over)
    return entry


def test_studio_bridge_xdrive_inbound(tmp_path):
    driver, _ = _driver({"cert_dir": str(tmp_path)})
    native = driver._studio_entry_to_native(_xdrive_entry())
    assert native["settings"]["decryption"].startswith(
        "mlkem768x25519plus.native.600s.")
    stream = native["streamSettings"]
    assert stream["network"] == "xdrive"
    assert stream["security"] == "none"
    assert stream["xdriveSettings"] == XDRIVE_SETTINGS
    assert native["sniffing"] == {"enabled": False}


def test_studio_bridge_xdrive_rejects_bad_shapes(tmp_path):
    driver, _ = _driver({"cert_dir": str(tmp_path)})
    for over in (
        {"protocol": "trojan", "security": "tls", "sni": "x.example.com"},
        {"security": "tls", "sni": "x.example.com"},
        {"security": "reality", "sni": "www.microsoft.com"},
        {"vless_encryption": "none"},
        {"flow": "xtls-rprx-vision"},
        {"xdrive_service": "google-drive"},  # needs 3 secrets + folder id
        {"xdrive_secret2": ""},
        {"xdrive_s3_endpoint": "ftp://x"},
        {"xdrive_service": "template", "xdrive_template": "not json"},
        {"xdrive_service": "template",
         "xdrive_template": '{"put":{"url":"https://x"}}'},
    ):
        try:
            driver._studio_entry_to_native(_xdrive_entry(**over))
        except CoreError:
            continue
        raise AssertionError(f"accepted bad xdrive entry {over}")


def test_listener_claims_skip_xdrive():
    driver, _ = _driver()
    claims = asyncio.run(driver.listener_claims())
    labels = {c.label for c in claims}
    assert "VLESS_ENC" in labels
    assert "VLESS_XDRIVE" not in labels  # no socket


def test_flow_policy_xdrive_and_encrypted():
    enc = {"network": "tcp", "tls": "none", "vless_encryption": ENC}
    out = XrayDriver._apply_flow_policy(
        {"flow": "xtls-rprx-vision"}, enc)
    assert out["flow"] == "xtls-rprx-vision"  # Vision over encryption
    xd = {"network": "xdrive", "tls": "none", "vless_encryption": ENC}
    out = XrayDriver._apply_flow_policy({"flow": "xtls-rprx-vision"}, xd)
    assert out["flow"] in ("", None) or out["flow"] != "xtls-rprx-vision"


# --------------------------------------------------------------------- #
# delivery
# --------------------------------------------------------------------- #

def test_describe_delivery_links_carry_encryption_and_xdrive():
    from app.cores.delivery import ArtifactKind

    driver, _ = _driver()
    profile = asyncio.run(driver.describe_delivery(_account()))
    links = [a.content for a in profile.sections[0].artifacts
             if a.kind == ArtifactKind.LINK]
    assert len(links) == 2
    enc_link = next(l for l in links if "type=tcp" in l)
    params = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(enc_link).query))
    assert params["encryption"] == ENC
    xd_link = next(l for l in links if "type=xdrive" in l)
    params = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(xd_link).query))
    assert params["encryption"] == ENC
    assert params["service"] == "s3"
    assert params["remoteFolder"] == "xdrive/tunnel1"
    assert json.loads(params["extra"]) == XDRIVE_SETTINGS
    assert json.loads(params["xdrive"]) == XDRIVE_SETTINGS
    assert "flow" not in params


def test_hostengine_reemits_encryption_and_xdrive():
    from app.portal.hostengine import _emit
    from app.utils.shareurl import parse_share_url

    from app.xray.vlessenc import xdrive_link_params

    params = {"type": "xdrive", "encryption": ENC, "security": "none",
              **xdrive_link_params(XDRIVE_SETTINGS)}
    link = ("vless://bf000d23-0752-40b4-affe-68f7707a9661@"
            "de.example.com:18452?" + urllib.parse.urlencode(params)
            + "#xd")
    parsed = parse_share_url(link)
    emitted = _emit(parsed, "xd")
    out = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(emitted).query))
    assert out["type"] == "xdrive"
    assert out["encryption"] == ENC
    assert json.loads(out["extra"]) == XDRIVE_SETTINGS
    assert json.loads(out["xdrive"]) == XDRIVE_SETTINGS


def test_legacy_v2ray_link_and_json():
    from app.subscription.v2ray import V2rayJsonConfig, V2rayShareLink

    link = V2rayShareLink.vless(
        remark="enc", address="de.example.com", port=18451,
        id="bf000d23-0752-40b4-affe-68f7707a9661", net="tcp",
        tls="none", encryption=ENC)
    params = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(link).query))
    assert params["encryption"] == ENC

    conf = V2rayJsonConfig()
    conf.add(
        remark="xd", address="de.example.com",
        inbound={
            "protocol": "vless", "network": "xdrive", "port": 18452,
            "tls": "none", "sni": [], "host": [], "path": "",
            "header_type": "", "fragment_setting": "",
            "noise_setting": "", "random_user_agent": False,
            "vless_encryption": ENC, "xdrive": XDRIVE_SETTINGS,
        },
        settings={"id": "bf000d23-0752-40b4-affe-68f7707a9661",
                  "flow": "xtls-rprx-vision"},
    )
    rendered = conf.render()
    configs = json.loads(rendered) if isinstance(rendered, str) else rendered
    if isinstance(configs, dict):
        configs = [configs]
    outbound = configs[0]["outbounds"][0]
    user = outbound["settings"]["vnext"][0]["users"][0]
    assert user["encryption"] == ENC
    assert user["flow"] is None  # refused on xdrive
    stream = outbound["streamSettings"]
    assert stream["network"] == "xdrive"
    assert stream["xdriveSettings"] == XDRIVE_SETTINGS
    assert outbound["mux"]["enabled"] is True


def test_clash_meta_encryption_and_xdrive_opts_singbox_skips():
    from app.platform.sub_formats import to_clash_meta, to_sing_box
    from app.xray.vlessenc import xdrive_link_params

    params = {"type": "xdrive", "encryption": ENC, "security": "none",
              **xdrive_link_params(XDRIVE_SETTINGS)}
    xd = ("vless://bf000d23-0752-40b4-affe-68f7707a9661@"
          "de.example.com:18452?" + urllib.parse.urlencode(params) + "#xd")
    enc = ("vless://bf000d23-0752-40b4-affe-68f7707a9661@"
           "de.example.com:18451?type=tcp&security=none&encryption="
           + urllib.parse.quote(ENC, safe="") + "#enc")
    yaml_text, _notes = to_clash_meta([xd, enc])
    assert "network: xdrive" in yaml_text
    assert "xdrive-opts:" in yaml_text
    assert "remote-folder: xdrive/tunnel1" in yaml_text
    assert "mux.cool:" in yaml_text
    assert f"encryption: {ENC}" in yaml_text
    # upstream sing-box: honest skip for both
    json_text, notes = to_sing_box([xd, enc])
    config = json.loads(json_text)
    tags = [o["tag"] for o in config["outbounds"]]
    assert "xd" not in tags and "enc" not in tags
    assert notes


def test_catalog_derives_client_encryption_and_xdrive():
    from app.xray.config import XRayConfig

    doc = {
        "inbounds": [
            {"tag": "enc", "protocol": "vless", "port": 18451,
             "settings": {"clients": [], "decryption": DEC},
             "streamSettings": {"network": "tcp", "security": "none"}},
            {"tag": "xd", "protocol": "vless", "port": 18452,
             "settings": {"clients": [], "decryption": DEC},
             "streamSettings": {"network": "xdrive",
                                "security": "none",
                                "xdriveSettings": XDRIVE_SETTINGS}},
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    config = XRayConfig(doc)
    by_tag = {i["tag"]: i for i in config.inbounds}
    assert by_tag["enc"]["vless_encryption"] == ENC
    assert by_tag["xd"]["network"] == "xdrive"
    assert by_tag["xd"]["xdrive"] == XDRIVE_SETTINGS
    assert by_tag["xd"]["vless_encryption"] == ENC


def test_xray_json_subscription_encryption_and_xdrive():
    """?format=v2ray-json renderer: array of full configs; XDRIVE gets
    native xdriveSettings + mux concurrency 8 (core refuses -1)."""
    from app.platform.sub_formats import to_xray_json
    from app.xray.vlessenc import xdrive_link_params

    params = {"type": "xdrive", "encryption": ENC, "security": "none",
              **xdrive_link_params(XDRIVE_SETTINGS)}
    xd = ("vless://bf000d23-0752-40b4-affe-68f7707a9661@"
          "de.example.com:18452?" + urllib.parse.urlencode(params) + "#xd")
    enc = ("vless://bf000d23-0752-40b4-affe-68f7707a9661@"
           "de.example.com:18451?type=tcp&security=none&encryption="
           + urllib.parse.quote(ENC, safe="") + "#enc")
    hy = ("hysteria2://secret@de.example.com:443?sni=de.example.com#hy")
    text, notes = to_xray_json([xd, enc, hy])
    configs = json.loads(text)
    assert [c["remarks"] for c in configs] == ["xd", "enc"]
    assert any("hysteria2" in n for n in notes)  # honest skip
    xd_out = configs[0]["outbounds"][0]
    assert xd_out["streamSettings"]["network"] == "xdrive"
    assert xd_out["streamSettings"]["xdriveSettings"] == XDRIVE_SETTINGS
    assert xd_out["mux"] == {"enabled": True, "concurrency": 8}
    xd_user = xd_out["settings"]["vnext"][0]["users"][0]
    assert xd_user["encryption"] == ENC
    assert "flow" not in xd_user
    enc_out = configs[1]["outbounds"][0]
    enc_user = enc_out["settings"]["vnext"][0]["users"][0]
    assert enc_user["encryption"] == ENC
    assert enc_out["streamSettings"]["network"] == "tcp"
