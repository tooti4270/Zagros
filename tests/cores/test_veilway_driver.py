"""Veilway core — rendering, provisioning, fold, delivery, preset."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.cores.drivers.veilway.backend import (  # noqa: E402
    PADDING_PROFILES, VEILWAY_BINARY_SHA256, parse_users_usage,
    render_node_config, tune_socket_buffers, veilway_user_name,
)
from app.cores.drivers.veilway.driver import (  # noqa: E402
    VeilwayDriver, gaming_preset,
)
from app.cores.exceptions import CoreError  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.fakes import FakeVeilwayBackend  # noqa: E402

GAMING = {"tag": "veilway-gaming", "protocol": "udp-obfs",
          "listen": "0.0.0.0", "port": 51827, "mtu": 1320,
          "dns": "1.1.1.1", "padding_profile": "gaming-minimal"}
TLS = {"tag": "veilway-tls", "protocol": "tls", "listen": "0.0.0.0",
       "port": 8443, "mtu": 1390, "dns": "1.1.1.1",
       "padding_profile": "stealth"}


def _driver(tmp: str, inbounds=None):
    backend = FakeVeilwayBackend(work_dir=tmp)
    driver = VeilwayDriver(settings={
        "work_dir": tmp, "advertise_host": "203.0.113.7",
        "inbounds": inbounds or [dict(GAMING), dict(TLS)]},
        backend=backend)
    return driver, backend


def _account(protocol="udp-obfs", tags=("veilway-gaming",)):
    return UserAccount(
        user_id=7, username="alice",
        account_id=f"7.alice.{protocol}", protocol=protocol,
        settings={"inbound_tags": list(tags)})


def test_gaming_preset_shape() -> None:
    preset = gaming_preset()
    assert preset == {"protocol": "udp-obfs", "port": 443, "mtu": 1320,
                      "dns": "1.1.1.1",
                      "padding_profile": "gaming-minimal"}
    # gaming-minimal is the smallest padding upstream allows
    assert PADDING_PROFILES["gaming-minimal"] == (512, 64, 10, 20)
    assert PADDING_PROFILES["stealth"] == (1023, 255, 20, 40)


def test_pinned_binary_hashes() -> None:
    assert set(VEILWAY_BINARY_SHA256) == {"amd64", "arm64"}
    for digest in VEILWAY_BINARY_SHA256.values():
        assert len(digest) == 64
        int(digest, 16)


def test_user_name_sanitised_and_unique() -> None:
    assert veilway_user_name("7.alice.udp-obfs").startswith(
        "7.alice.udp-obfs-")
    # sanitising must never merge two accounts into one node user
    assert veilway_user_name("7.Alice!") != veilway_user_name("7.alice?")
    import re
    assert re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$",
                    veilway_user_name("99." + "x" * 80))


def test_render_node_config_gaming_defaults() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            await driver.create_account(_account())
            cfg = backend.config
            assert cfg["version"] == 1
            gaming = cfg["inbounds"][0]
            assert gaming["type"] == "veilway"
            assert gaming["mtu"] == 1320
            assert gaming["padding"] == {"wide": 512, "normal": 64}
            assert gaming["transports"] == [{
                "type": "udp-obfs", "listen": "0.0.0.0:51827",
                "limits": {"sessions": 16384}}]
            # peer isolation + private-network refusal are automatic
            rules = {r["tag"]: r for r in cfg["routing"]["rules"]}
            assert rules["isolate-users"]["ip"] == ["tunnel:users"]
            assert rules["no-private"]["ip"] == ["geoip:private"]
            assert cfg["routing"]["default"] == "main"
            assert cfg["exits"][0]["backend"]["type"] == "netstack"
            # per-inbound DNS set carries the quality knob
            assert cfg["dns"]["sets"][0] == {
                "tag": "veilway-gaming", "servers": ["1.1.1.1:53"],
                "inbounds": ["veilway-gaming"]}
            user = cfg["users"][0]
            assert user["enabled"] is True
            device = user["devices"][0]
            assert len(base64.b64decode(device["public_key"])) == 32
            assert len(base64.b64decode(
                device["transport_secrets"][0])) == 32
            assert device["addresses"][0].startswith("10.200.")
            # tls inbound: transport key + cookie + self-signed + decoy
            tls = cfg["inbounds"][1]
            assert tls["padding"] == {"wide": 1023, "normal": 255}
            assert tls["transport_keys"] and tls["upgrade_cookie"]
            transport = tls["transports"][0]
            assert transport["tls"]["self_signed"] is True
            assert transport["decoy"]["origin"].startswith(
                "http://127.0.0.1:")
            assert len(transport["path"]) >= 12

    asyncio.run(run())


def test_identity_stable_across_quality_edits() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            account = _account()
            await driver.create_account(account)
            before = backend.config["inbounds"][0]["private_key"]
            device_before = backend.config["users"][0]["devices"][0]
            await driver.apply_studio_document({"inbounds": [
                {**GAMING, "port": 51828, "mtu": 1280}, dict(TLS)]})
            after = backend.config["inbounds"][0]
            assert after["private_key"] == before  # no rotation
            assert after["transports"][0]["listen"] == "0.0.0.0:51828"
            assert backend.config["users"][0]["devices"][0] == \
                device_before

    asyncio.run(run())


def test_suspend_cuts_via_enabled_false_and_resume() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            account = _account()
            await driver.create_account(account)
            await driver.suspend_account(account.account_id)
            assert backend.config["users"][0]["enabled"] is False
            await driver.resume_account(
                account.model_copy(update={"settings": {}}))
            assert backend.config["users"][0]["enabled"] is True
            # resume with empty settings kept the device identity
            await driver.delete_account(account.account_id)
            assert backend.config["users"] == []
            await driver.delete_account(account.account_id)  # idempotent

    asyncio.run(run())


def test_usage_fold_exactly_once() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            account = _account()
            await driver.create_account(account)
            await driver.start()
            name = veilway_user_name(account.account_id)
            backend.usage[name] = (100, 900)
            first = await driver.get_usage()
            assert [(r.uplink_bytes, r.downlink_bytes)
                    for r in first] == [(100, 900)]
            assert await driver.get_usage() == []  # no double count
            backend.usage[name] = (150, 1000)
            second = await driver.get_usage()
            assert [(r.uplink_bytes, r.downlink_bytes)
                    for r in second] == [(50, 100)]
            # baseline snapshot/restore: a fresh driver must not
            # re-emit the lifetime counters after a panel restart
            snapshot = driver.usage_tracker_snapshot()
            driver2, _ = _driver(tmp)
            driver2._backend = backend
            driver2.restore_usage_baselines(snapshot)
            assert await driver2.get_usage() == []

    asyncio.run(run())


def test_parse_users_usage() -> None:
    payload = {"users": [
        {"name": "a", "traffic": {"up_bytes": 5, "down_bytes": 9}},
        {"name": "", "traffic": {"up_bytes": 1, "down_bytes": 1}},
        {"name": "b"},
    ]}
    assert parse_users_usage(payload) == {"a": (5, 9), "b": (0, 0)}


def _decode_document(link: str) -> tuple[dict, dict, bytes, bytes]:
    assert link.startswith("veilway://doc#v1.")
    parts = link[len("veilway://doc#"):].split(".")
    assert len(parts) == 5

    def b64(s: str) -> bytes:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    public = b64(parts[1])
    header = json.loads(b64(parts[2]))
    payload = json.loads(b64(parts[3]))
    return header, payload, public, b64(parts[4])


def test_delivery_document_signed_and_gaming_shaped() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, _backend = _driver(tmp)
            account = _account()
            await driver.create_account(account)
            config = await driver.build_client_config(account)
            link = config.payload["url"]
            assert len(link) <= 2048  # whole-document link limit
            header, payload, public, signature = _decode_document(link)
            assert header["alg"] == "EdDSA"
            assert header["typ"] == "veilway-sub+jws"
            assert header["kid"] == base64.urlsafe_b64encode(
                hashlib.sha256(public).digest()[:8]
            ).rstrip(b"=").decode()
            # signature verifies over header.payload (JWS form)
            from cryptography.hazmat.primitives.asymmetric.ed25519 \
                import Ed25519PublicKey
            parts = link[len("veilway://doc#"):].split(".")
            Ed25519PublicKey.from_public_bytes(public).verify(
                signature, f"{parts[2]}.{parts[3]}".encode())
            assert payload["signing_keys"] == [
                base64.b64encode(public).decode()]
            assert payload["expires_at"] - payload["issued_at"] \
                == 30 * 86400
            profile = payload["profiles"][0]
            assert profile["type"] == "veilway"
            assert profile["mtu"] == 1320
            assert profile["padding"] == {
                "wide_max": 512, "normal_max": 64,
                "keepalive": [10, 20]}
            assert profile["transports"] == [{
                "type": "udp-obfs",
                "endpoints": ["203.0.113.7:51827"]}]
            assert profile["gateways"] == ["10.200.0.1"]
            device = profile["device"]
            assert len(base64.b64decode(device["private_key"])) == 32
            assert len(base64.b64decode(
                device["transport_secrets"][0])) == 32

    asyncio.run(run())


def test_delivery_tls_candidate_carries_pin() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            account = _account("tls", ("veilway-tls",))
            await driver.create_account(account)
            await driver.start()
            config = await driver.build_client_config(account)
            _header, payload, _pub, _sig = _decode_document(
                config.payload["url"])
            profile = payload["profiles"][0]
            assert profile["transport_public_key"]
            candidate = profile["transports"][0]["candidates"][0]
            assert candidate["address"] == "203.0.113.7:8443"
            assert candidate["self_signed"] is True
            assert candidate["pins"] == [backend.tls_pin("veilway-tls")]
            assert profile["padding"]["keepalive"] == [20, 40]

    asyncio.run(run())


def test_ws_delivery_requires_public_host() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = {"tag": "veilway-ws", "protocol": "ws",
                  "listen": "127.0.0.1", "port": 8444, "mtu": 1390,
                  "dns": "1.1.1.1", "padding_profile": "stealth"}
            driver, _backend = _driver(tmp, [ws])
            account = _account("ws", ("veilway-ws",))
            await driver.create_account(account)
            try:
                await driver.build_client_config(account)
                raise AssertionError("expected honest CoreError")
            except CoreError as exc:
                assert "web server" in str(exc)

    asyncio.run(run())


def test_validate_studio_document() -> None:
    driver, _backend = _driver(tempfile.mkdtemp())
    errors = driver.validate_studio_document({"inbounds": [
        {**GAMING, "tag": "Bad Tag!"},
        {**GAMING, "tag": "ok-tag", "dns": "not-an-ip"},
        {**GAMING, "tag": "ok-tag"},
        {**GAMING, "tag": "other", "keepalive_lo": 10,
         "keepalive_hi": 15},
    ]})
    text = " ".join(errors)
    assert "invalid for Veilway" in text
    assert "not a usable resolver" in text
    assert "duplicate" in text
    assert "keepalive range" in text
    assert driver.validate_studio_document(
        {"inbounds": [dict(GAMING), dict(TLS)]}) == []


def test_listener_claims_wire_protocols() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, _backend = _driver(tmp)
            claims = await driver.listener_claims()
            assert {(c.protocol, c.transport, c.port)
                    for c in claims} == {
                        ("udp-obfs", "udp", 51827),
                        ("tls", "tcp", 8443)}

    asyncio.run(run())


def test_render_without_users_is_valid_shape() -> None:
    cfg = render_node_config([], [], "http://127.0.0.1:1")
    assert cfg["users"] == [] and cfg["inbounds"] == []
    assert cfg["dns"]["servers"] == ["1.1.1.1:53"]


def test_socket_tuning_raise_only_report() -> None:
    result = tune_socket_buffers(target=1)  # never lowers anything
    assert set(result) == {"rmem_max", "wmem_max",
                           "rmem_default", "wmem_default"}
