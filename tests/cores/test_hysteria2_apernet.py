"""Standalone Hysteria2 (apernet) core tests.

Covers the acceptance surface that distinguishes this core from
sing-box's built-in Hysteria2: external-HTTP-auth decisions (users
live in the panel), native kick on suspend (no restart), Traffic
Stats accounting folded exactly once, hy2:// delivery that the
subscription clash/sing-box renderers digest, pinned-binary
fail-closed install, and the wizard blueprint shape.
"""
from __future__ import annotations

import asyncio
import json
import sys
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.cores.drivers.hysteria2_apernet.backend import (  # noqa: E402
    HY2_BINARY_SHA256,
    HY2_TAG,
    LocalHysteria2Backend,
    auth_decision,
    build_hy2_link,
    parse_online,
    parse_traffic,
    render_server_config,
)
from app.cores.drivers.hysteria2_apernet.driver import (  # noqa: E402
    CORE_ID,
    Hysteria2ApernetDriver,
    gaming_preset,
)
from app.cores.exceptions import CoreError  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.fakes import FakeHysteria2ApernetBackend  # noqa: E402

INBOUND = {
    "tag": "hy2-main", "protocol": "hysteria2", "listen": "0.0.0.0",
    "port": 8443, "sni": "www.bing.com", "cert_mode": "self-signed",
    "obfs_mode": "salamander", "up_mbps": 0, "down_mbps": 0,
    "masquerade": "https://www.bing.com",
}


def _driver(tmp_path, inbounds=None):
    backend = FakeHysteria2ApernetBackend(work_dir=str(tmp_path))
    driver = Hysteria2ApernetDriver(settings={
        "work_dir": str(tmp_path), "advertise_host": "vpn.example.test",
        "inbounds": inbounds or [dict(INBOUND)],
    }, backend=backend)
    return driver, backend


def _account(name="alice", tags=("hy2-main",), **kw):
    return UserAccount(
        user_id=kw.pop("user_id", 7), username=name,
        account_id=f"7.{name}.hysteria2", protocol="hysteria2",
        settings={"inbound_tags": list(tags)}, **kw)


# --------------------------------------------------------------------- #
# auth decisions (users live in the panel)
# --------------------------------------------------------------------- #
def test_auth_decision_grants_enabled_granted_account_only():
    state = {"accounts": {
        "7.alice.hysteria2": {"password": "pw-alice", "enabled": True,
                              "inbound_tags": ["hy2-main"]},
        "8.bob.hysteria2": {"password": "pw-bob", "enabled": False,
                            "inbound_tags": ["hy2-main"]},
        "9.carol.hysteria2": {"password": "pw-carol", "enabled": True,
                              "inbound_tags": ["other-tag"]},
    }}
    assert auth_decision(state, "hy2-main", "pw-alice") == (
        True, "7.alice.hysteria2")
    assert auth_decision(state, "hy2-main", "pw-bob") == (False, "")
    assert auth_decision(state, "hy2-main", "pw-carol") == (False, "")
    assert auth_decision(state, "hy2-main", "wrong") == (False, "")
    assert auth_decision(state, "hy2-main", "") == (False, "")


def test_auth_http_server_roundtrip(tmp_path):
    """The real loopback auth callback: token gate + {ok,id} contract."""
    backend = LocalHysteria2Backend({"work_dir": str(tmp_path)})
    backend.save_state({
        "auth_token": "tok123",
        "accounts": {"7.alice.hysteria2": {
            "password": "pw-alice", "enabled": True,
            "inbound_tags": ["hy2-main"]}},
        "inbounds": {},
    })
    port = backend._auth.start()
    try:
        def call(token, auth):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/auth/hy2-main?t={token}",
                data=json.dumps(
                    {"addr": "203.0.113.9:51234", "auth": auth,
                     "tx": 0}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read())

        assert call("tok123", "pw-alice") == {
            "ok": True, "id": "7.alice.hysteria2"}
        assert call("tok123", "nope") == {"ok": False, "id": ""}
        assert call("bad-token", "pw-alice") == {"ok": False, "id": ""}
        assert backend.last_auth_ip("7.alice.hysteria2") == "203.0.113.9"
    finally:
        backend._auth.stop()


# --------------------------------------------------------------------- #
# config render + stats parsing
# --------------------------------------------------------------------- #
def test_render_server_config_quality_knobs():
    text = render_server_config(
        dict(INBOUND), {"obfs_password": "obfs1", "stats_secret": "s3"},
        auth_url="http://127.0.0.1:9999/auth/hy2-main?t=tok",
        cert_path="/x/cert.pem", key_path="/x/key.pem", stats_port=19999)
    assert 'listen: "0.0.0.0:8443"' in text
    assert "type: http" in text and "/auth/hy2-main" in text
    assert "type: salamander" in text and '"obfs1"' in text
    assert "bandwidth:" not in text  # 0 caps = section omitted (gaming)
    assert "masquerade:" in text and "rewriteHost: true" in text
    assert 'listen: "127.0.0.1:19999"' in text and '"s3"' in text

    capped = render_server_config(
        {**INBOUND, "up_mbps": 50, "down_mbps": 100,
         "obfs_mode": "none", "masquerade": ""},
        {"stats_secret": "s3"}, auth_url="http://127.0.0.1:9/auth/x",
        cert_path="/x/c", key_path="/x/k", stats_port=1)
    assert 'up: "50 mbps"' in capped and 'down: "100 mbps"' in capped
    assert "salamander" not in capped and "masquerade:" not in capped


def test_parse_traffic_direction_and_online():
    # client perspective (proven live): tx = upload, rx = download
    assert parse_traffic('{"a": {"tx": 977, "rx": 8003957}}') == {
        "a": (977, 8003957)}
    assert parse_traffic("{}") == {}
    assert parse_online('{"a": 2}') == {"a": 2}
    with pytest.raises(CoreError):
        parse_traffic("not json")


def test_pinned_binary_hashes_fail_closed_shape():
    assert HY2_TAG == "app/v2.14.0"
    assert set(HY2_BINARY_SHA256) == {"amd64", "arm64"}
    for digest in HY2_BINARY_SHA256.values():
        assert len(digest) == 64 and all(
            c in "0123456789abcdef" for c in digest)


# --------------------------------------------------------------------- #
# driver behaviour on the fake backend
# --------------------------------------------------------------------- #
def test_suspend_kicks_without_restart_and_resume_restores(tmp_path):
    async def run():
        driver, backend = _driver(tmp_path)
        await driver.start()
        alice, bob = _account("alice"), _account("bob", user_id=8)
        bob.account_id = "8.bob.hysteria2"
        await driver.create_account(alice)
        await driver.create_account(bob)
        reconciles = len(backend.reconciled)
        await driver.suspend_account(alice.account_id)
        assert backend.kicks == [("hy2-main", [alice.account_id])]
        assert len(backend.reconciled) == reconciles  # no restart
        state = backend.state_on_disk()
        assert auth_decision(state, "hy2-main",
                             alice.settings["password"]) == (False, "")
        assert auth_decision(state, "hy2-main",
                             bob.settings["password"])[0] is True
        await driver.resume_account(alice)
        state = backend.state_on_disk()
        assert auth_decision(state, "hy2-main",
                             alice.settings["password"])[0] is True
        await driver.delete_account(bob.account_id)
        assert ("hy2-main", [bob.account_id]) in backend.kicks
    asyncio.run(run())


def test_usage_folds_exactly_once_and_survives_counter_reset(tmp_path):
    async def run():
        driver, backend = _driver(tmp_path)
        await driver.start()
        alice = _account()
        await driver.create_account(alice)
        backend.traffic["hy2-main"] = {alice.account_id: (1000, 5000)}
        first = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in first] == [
            (1000, 5000)]
        assert await driver.get_usage() == []  # stable, no double count
        backend.traffic["hy2-main"] = {alice.account_id: (1500, 9000)}
        second = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in second] == [
            (500, 4000)]
        # daemon restart: counters reset — new generation counts once
        backend.traffic["hy2-main"] = {alice.account_id: (10, 20)}
        third = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in third] == [
            (10, 20)]
        assert await driver.get_usage() == []
        # recorder baseline contract: string keys, sub-cursor + sum
        snap = driver.usage_tracker_snapshot([alice.account_id])
        assert snap[alice.account_id] == (10, 20)
        assert snap[f"{alice.account_id}::hy2::hy2-main"] == (10, 20)
        assert driver.usage_tracker_snapshot(["nobody"]) == {}
        # a fresh driver restored from the snapshot re-emits nothing
        driver2, backend2 = _driver(tmp_path)
        await driver2.start()
        await driver2.create_account(alice)
        driver2.restore_usage_baselines(snap)
        backend2.traffic["hy2-main"] = {alice.account_id: (10, 20)}
        assert await driver2.get_usage() == []
    asyncio.run(run())


def test_online_devices_unique_user_with_sessions(tmp_path):
    async def run():
        driver, backend = _driver(tmp_path)
        await driver.start()
        alice = _account()
        await driver.create_account(alice)
        backend.online["hy2-main"] = {alice.account_id: 3}
        devices = await driver.get_online_devices()
        assert len(devices) == 1
        assert devices[0].account_id == alice.account_id
        assert devices[0].metadata == {"sessions": 3}
    asyncio.run(run())


def test_delivery_link_and_subscription_formats(tmp_path):
    async def run():
        driver, backend = _driver(tmp_path)
        await driver.start()
        alice = _account()
        await driver.create_account(alice)
        profile = await driver.describe_delivery(alice)
        assert profile.core_id == CORE_ID
        section = profile.sections[0]
        assert "apernet" in section.title
        link = section.artifacts[0].content
        assert link.startswith("hy2://")
        assert "obfs=salamander" in link and "insecure=1" in link
        assert "sni=www.bing.com" in link
        # subscription renderers digest the same link shape
        from app.platform.sub_formats import to_clash_meta, to_sing_box
        clash, notes = to_clash_meta([link])
        assert "type: hysteria2" in clash and "obfs-password" in clash
        singbox, _ = to_sing_box([link])
        doc = json.loads(singbox)
        outbounds = [o for o in doc["outbounds"]
                     if o.get("type") == "hysteria2"]
        assert outbounds and outbounds[0]["obfs"]["type"] == "salamander"
        assert outbounds[0]["password"] == alice.settings["password"]
    asyncio.run(run())


def test_studio_document_validation_and_obfs_identity(tmp_path):
    async def run():
        driver, backend = _driver(tmp_path)
        await driver.start()
        errors = driver.validate_studio_document({"inbounds": [
            {**INBOUND, "sni": "203.0.113.1"},
            {**INBOUND, "tag": "hy2-main"},  # duplicate tag+port
            {**INBOUND, "tag": "Bad Tag!", "port": 99999},
        ]})
        assert any("SNI" in e for e in errors)
        assert any("duplicate" in e for e in errors)
        assert any("invalid" in e for e in errors)
        # operator-supplied obfs moves into state, never the document
        await driver.apply_studio_document({"inbounds": [
            {**INBOUND, "obfs": "operator-obfs"}]})
        exported = driver.export_config_document()
        assert exported["inbounds"][0]["has_obfs"] is True
        assert "obfs" not in exported["inbounds"][0]
        assert "operator-obfs" not in json.dumps(exported)
        assert backend.state_on_disk()["inbounds"]["hy2-main"][
            "obfs_password"] == "operator-obfs"
        # blank obfs on edit keeps the minted identity
        await driver.apply_studio_document(
            {"inbounds": [{**INBOUND, "port": 8444}]})
        assert backend.state_on_disk()["inbounds"]["hy2-main"][
            "obfs_password"] == "operator-obfs"
        claims = await driver.listener_claims()
        assert [(c.transport, c.port, c.core_id) for c in claims] == [
            ("udp", 8444, CORE_ID)]
    asyncio.run(run())


def test_gaming_preset_shape():
    preset = gaming_preset()
    assert preset["port"] == 443
    assert preset["obfs_mode"] == "salamander"
    assert preset["up_mbps"] == 0 and preset["down_mbps"] == 0


def test_wizard_blueprint_quality_knobs_only():
    from app.studio.wizard import blueprint_for, wizard_supported

    assert wizard_supported(CORE_ID)
    blueprint = blueprint_for(CORE_ID)
    proto = blueprint["protocols"][0]
    assert proto["id"] == "hysteria2"
    assert "apernet" in proto["label"]
    fields = proto["transports"][0]["securities"][0]["fields"]
    keys = [f["key"] for f in fields]
    assert keys[:6] == ["sni", "obfs_mode", "obfs", "cert_mode",
                        "up_mbps", "down_mbps"]
    advanced = [f["key"] for f in fields if f.get("section") == "advanced"]
    assert advanced == ["masquerade", "certificate_path",
                        "certificate_key_path"]


def test_link_builder_escapes_password():
    link = build_hy2_link(password="p@ss:word", host="203.0.113.7",
                          port=443, sni="www.bing.com",
                          obfs_password="o1", insecure=True,
                          remark="Hysteria2 apernet · hy2-main")
    assert link.startswith("hy2://p%40ss%3Aword@203.0.113.7:443?")
    assert "obfs-password=o1" in link
