"""Executable tests for SingBoxDriver: config rendering, user lifecycle,
routing/outbound translation fidelity, chain ingress, sealed payloads.

Run: pytest tests/cores/test_singbox_driver.py -v   OR   python tests/cores/test_singbox_driver.py
"""
from __future__ import annotations

import asyncio
import sys
import traceback
import types as _types
import urllib.parse
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.cores import CoreError, CoreState  # noqa: E402
from app.cores.drivers.singbox import SingBoxDriver  # noqa: E402
from app.cores.outbounds import Outbound, OutboundKind  # noqa: E402
from app.cores.routing import RouteContext, RoutingRule, RuleAction, RuleMatcher  # noqa: E402
from app.cores.types import CoreMetrics, UserAccount  # noqa: E402


class FakeSingBoxBackend:
    def __init__(self, running: bool = False):
        self.configs: list[dict] = []
        self.running = running
        self.restarts = 0
        self.started = 0
        self.stopped = 0

    def apply_config(self, config: dict[str, Any]) -> None:
        self.configs.append(config)

    def wait_listeners(self, config: dict[str, Any]) -> None:
        pass

    def start(self): self.running = True; self.started += 1
    def stop(self): self.running = False; self.stopped += 1

    def restart(self):
        self.restarts += 1

    def is_running(self): return self.running
    def version(self): return "1.11.4"
    def metrics(self): return CoreMetrics(cpu_percent=3.0, memory_bytes=51_000_000)
    def logs(self, tail: int = 200): return [f"sing-box log {i}" for i in range(min(tail, 2))]


class FakeStatsSource:
    """Fake TrafficStatsSource: hand-set cumulative counters per user."""

    def __init__(self):
        self.counters: dict[str, tuple[int, int]] = {}
        self.fails = 0

    def query_user_counters(self) -> dict[str, tuple[int, int]]:
        if self.fails:
            self.fails -= 1
            raise CoreError("stats API unreachable (simulated)")
        return dict(self.counters)


def _driver(settings: dict | None = None, running: bool = False,
            stats: FakeStatsSource | None = None):
    backend = FakeSingBoxBackend(running=running)
    stats = stats or FakeStatsSource()
    return SingBoxDriver(settings=settings, backend=backend, stats=stats), backend, stats


def _vless(**over) -> UserAccount:
    base = dict(user_id=1, username="alice", account_id="1.alice", protocol="vless",
                settings={"id": "b831381d-6324-4d53-ad4f-8cda48b30811"})
    base.update(over)
    return UserAccount(**base)


def _inbound(config: dict, tag: str) -> dict:
    return next(i for i in config["inbounds"] if i["tag"] == tag)


# --------------------------------------------------------------------------- #

def test_persisted_self_installed_binary_survives_backend_recreation(tmp_path) -> None:
    from app.cores.drivers.singbox.backend import LocalSingBoxBackend

    binary = tmp_path / "sing-box"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    backend = LocalSingBoxBackend({
        "work_dir": str(tmp_path),
        # Exact persisted shape: a bare name, while SELF_INSTALL
        # had actually written work_dir/sing-box.
        "executable_path": "sing-box",
    })
    assert backend.executable == str(binary)
    assert backend._proc.argv[0] == str(binary)


def test_listener_readiness_classifies_native_quic_as_udp() -> None:
    from app.cores.drivers.singbox.backend import LocalSingBoxBackend

    expected = LocalSingBoxBackend._expected_listeners({
        "inbounds": [
            {"type": "hysteria2", "listen_port": 4430},
            {"type": "tuic", "listen_port": 5443},
            {"type": "vless", "listen_port": 8443},
            {"type": "shadowsocks", "listen_port": 8388},
        ],
        "experimental": {
            "v2ray_api": {"listen": "127.0.0.1:19091"},
            "clash_api": {"external_controller": "[::1]:19092"},
        },
    })
    assert expected == {
        ("udp", 4430), ("udp", 5443), ("tcp", 8443),
        ("tcp", 8388), ("udp", 8388),
        ("tcp", 19091), ("tcp", 19092),
    }


def test_probe_positive_stats_failure_blocks_running_state() -> None:
    """A configured stats API is readiness, not a later yellow warning."""
    stats = FakeStatsSource()
    stats.fails = 1
    driver, backend, _ = _driver(stats=stats)

    async def run():
        try:
            await driver.start()
            raise AssertionError("stats readiness failure must reject start")
        except CoreError as exc:
            assert "stats listener failed readiness" in str(exc)

    asyncio.run(run())
    assert backend.started == 1
    assert backend.stopped == 1
    assert backend.running is False


def test_singbox_hysteria_runtime_test() -> None:
    """Legacy generic-TLS ALPN is repaired to Hysteria2's real QUIC ALPN."""
    async def run():
        driver, backend, _ = _driver({"advertise_host": "203.0.113.7"})
        driver._studio_materialize_certificate = lambda *_args: ("/cert.pem", "/key.pem")
        await driver.apply_studio_document({"inbounds": [{
            "tag": "hy-runtime", "protocol": "hysteria2",
            "listen": "0.0.0.0", "port": 4430,
            "transport": "quic", "security": "tls",
            "sni": "hy.example.com", "alpn": ["h2", "http/1.1"],
        }]})
        account = UserAccount(
            user_id=2, username="hy", account_id="2.hy",
            protocol="hysteria2", settings={"password": "secret"})
        await driver.create_account(account)
        inbound = _inbound(backend.configs[-1], "hy-runtime")
        assert inbound["tls"]["enabled"] is True
        assert inbound["tls"]["alpn"] == ["h3"]
        profile = await driver.describe_delivery(account)
        link = next(a.content for a in profile.sections[0].artifacts
                    if getattr(a.kind, "value", a.kind) == "link")
        assert urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)["alpn"] == ["h3"]

    asyncio.run(run())


def test_singbox_tuic_runtime_test() -> None:
    """TUIC rendering/delivery uses h3 while retaining protocol extras."""
    async def run():
        driver, backend, _ = _driver({"advertise_host": "203.0.113.7"})
        driver._studio_materialize_certificate = lambda *_args: ("/cert.pem", "/key.pem")
        await driver.apply_studio_document({"inbounds": [{
            "tag": "tuic-runtime", "protocol": "tuic",
            "listen": "0.0.0.0", "port": 5443,
            "transport": "quic", "security": "tls",
            "sni": "tuic.example.com", "alpn": ["h2", "http/1.1"],
            "congestion_control": "bbr", "zero_rtt": False,
        }]})
        account = UserAccount(
            user_id=3, username="tuic", account_id="3.tuic",
            protocol="tuic", settings={
                "uuid": "2dc9a20f-38d9-4d1e-a5b9-c32c4a141433",
                "password": "secret",
            })
        await driver.create_account(account)
        inbound = _inbound(backend.configs[-1], "tuic-runtime")
        assert inbound["tls"]["alpn"] == ["h3"]
        assert inbound["congestion_control"] == "bbr"
        profile = await driver.describe_delivery(account)
        link = next(a.content for a in profile.sections[0].artifacts
                    if getattr(a.kind, "value", a.kind) == "link")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
        assert query["alpn"] == ["h3"]
        assert query["congestion_control"] == ["bbr"]
        assert query["udp_relay_mode"] == ["native"]

    asyncio.run(run())


def _anytls(**over) -> UserAccount:
    base = dict(user_id=4, username="dana", account_id="4.dana", protocol="anytls",
                settings={"password": "anytls-secret"})
    base.update(over)
    return UserAccount(**base)


def test_anytls_listed_in_core_catalog_protocols() -> None:
    # the Cores catalog renders its protocol chips from driver metadata
    assert "anytls" in SingBoxDriver.metadata.protocols


def test_singbox_anytls_derived_listener_and_delivery() -> None:
    """Derived (no studio document) render: anytls gets a TLS listener with
    per-user passwords at parity with hysteria2/tuic, plus a valid
    anytls:// share link whose password is the provisioned one."""
    async def run():
        driver, backend, _ = _driver({"advertise_host": "203.0.113.7"})
        driver._studio_materialize_certificate = lambda *_args: ("/cert.pem", "/key.pem")
        account = _anytls(settings={})  # no password: provisioning must mint one
        await driver.create_account(account)
        minted = account.settings["password"]
        assert minted
        inbound = _inbound(backend.configs[-1], "anytls-in")
        assert inbound["type"] == "anytls"
        assert inbound["listen_port"] == 8447
        assert inbound["users"] == [{"name": "4.dana", "password": minted}]
        # TLS is mandatory for anytls; TCP/TLS — no QUIC extras leak in
        assert inbound["tls"] == {"enabled": True, "server_name": "",
                                  "certificate_path": "/cert.pem", "key_path": "/key.pem"}
        assert "congestion_control" not in inbound
        assert "transport" not in inbound

        profile = await driver.describe_delivery(account)
        link = next(a.content for a in profile.sections[0].artifacts
                    if getattr(a.kind, "value", a.kind) == "link")
        parts = urllib.parse.urlsplit(link)
        assert parts.scheme == "anytls"
        # the anytls-go scheme carries the password as the URI userinfo
        assert urllib.parse.unquote(parts.username or "") == minted
        assert parts.hostname == "203.0.113.7" and parts.port == 8447
        # the derived listener's panel-minted cert is self-signed → honest insecure=1
        assert urllib.parse.parse_qs(parts.query)["insecure"] == ["1"]

        cfg = await driver.build_client_config(account)
        outbound = cfg.payload["outbounds"][0]
        assert outbound["type"] == "anytls"
        assert outbound["password"] == minted
        assert outbound["tls"]["enabled"] is True and outbound["tls"]["insecure"] is True

    asyncio.run(run())


def test_singbox_anytls_usage_counted_once() -> None:
    async def run() -> None:
        driver, _b, stats = _driver()
        driver._studio_materialize_certificate = lambda *_args: ("/cert.pem", "/key.pem")
        await driver.create_account(_anytls())
        # the account joins the stats user list exactly once
        api = driver.render_config()["experimental"]["v2ray_api"]
        assert api["stats"]["users"].count("4.dana") == 1
        assert "anytls-in" in api["stats"]["inbounds"]

        stats.counters = {"4.dana": (2000, 7000)}
        first = await driver.get_usage()
        assert len(first) == 1
        assert (first[0].uplink_bytes, first[0].downlink_bytes) == (2000, 7000)
        stats.counters = {"4.dana": (2500, 7000)}
        second = await driver.get_usage()
        assert len(second) == 1
        assert (second[0].uplink_bytes, second[0].downlink_bytes) == (500, 0)

    asyncio.run(run())


def test_singbox_anytls_suspend_resume_parity() -> None:
    async def main():
        driver, backend, _s = _driver()
        driver._studio_materialize_certificate = lambda *_args: ("/cert.pem", "/key.pem")
        await driver.create_account(_anytls())
        assert len(_inbound(backend.configs[-1], "anytls-in")["users"]) == 1
        await driver.suspend_account("4.dana")
        tags = {i["tag"] for i in backend.configs[-1]["inbounds"]}
        assert "anytls-in" not in tags
        await driver.resume_account(_anytls())
        assert len(_inbound(backend.configs[-1], "anytls-in")["users"]) == 1

    asyncio.run(main())


def test_singbox_anytls_studio_padding_scheme_mirrored_to_client() -> None:
    """A studio anytls listener's padding scheme reaches the sing-box JSON
    client payload (the share link has no parameter for it)."""
    async def run():
        driver, backend, _ = _driver({"advertise_host": "203.0.113.7"})
        driver._studio_materialize_certificate = lambda *_args: ("/cert.pem", "/key.pem")
        await driver.apply_studio_document({"inbounds": [{
            "tag": "anytls-studio", "protocol": "anytls",
            "listen": "0.0.0.0", "port": 8447,
            "transport": "tcp", "security": "tls", "sni": "at.example.com",
            "password": "listener-secret",
            "padding_scheme": "stop=8\n0=30-30",
        }]})
        account = _anytls()
        await driver.create_account(account)
        inbound = _inbound(backend.configs[-1], "anytls-studio")
        # panel users replace the bootstrap listener user once assigned
        assert inbound["users"] == [{"name": "4.dana", "password": "anytls-secret"}]
        assert inbound["padding_scheme"] == ["stop=8", "0=30-30"]
        items = await driver.client_config_items(account)
        assert len(items) == 1
        outbound = items[0].payload["outbounds"][0]
        assert outbound["type"] == "anytls"
        assert outbound["padding_scheme"] == ["stop=8", "0=30-30"]
        profile = await driver.describe_delivery(account)
        link = next(a.content for a in profile.sections[0].artifacts
                    if getattr(a.kind, "value", a.kind) == "link")
        assert link.startswith("anytls://anytls-secret@203.0.113.7:8447/")

    asyncio.run(run())


def test_render_contains_all_protocol_inbounds_and_users() -> None:
    async def main():
        driver, backend, _s = _driver()
        await driver.create_account(_vless())
        config = backend.configs[-1]
        tags = {i["tag"] for i in config["inbounds"]}
        # sing-box >=1.11 rejects empty-user inbounds → only populated ones render
        assert {"vless-in"} <= tags
        assert "vmess-in" not in tags
        users = _inbound(config, "vless-in")["users"]
        assert users == [{"name": "1.alice", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}]

    asyncio.run(main())


def test_suspend_removes_user_from_rendered_config_and_resume_restores() -> None:
    async def main():
        driver, backend, _s = _driver()
        await driver.create_account(_vless())
        await driver.suspend_account("1.alice")
        # suspended user → no enabled users → inbound omitted from render
        tags = {i["tag"] for i in backend.configs[-1]["inbounds"]}
        assert "vless-in" not in tags
        await driver.resume_account(_vless())
        assert len(_inbound(backend.configs[-1], "vless-in")["users"]) == 1

    asyncio.run(main())


def test_sync_accounts_converges_wholesale() -> None:
    async def main():
        driver, backend, _s = _driver()
        await driver.create_account(_vless())
        await driver.create_account(_vless(account_id="9.stale", user_id=9, username="stale"))
        await driver.sync_accounts([_vless()])
        users = _inbound(backend.configs[-1], "vless-in")["users"]
        assert [u["name"] for u in users] == ["1.alice"]

    asyncio.run(main())


def test_running_core_restarts_on_republish_stopped_core_only_renders() -> None:
    async def main():
        driver, backend, _s = _driver(running=True)
        await driver.create_account(_vless())
        assert backend.restarts == 1
        driver2, backend2, _s2 = _driver(running=False)
        await driver2.create_account(_vless())
        assert backend2.restarts == 0 and len(backend2.configs) == 1

    asyncio.run(main())


def test_routing_translation_fidelity_and_no_silent_drops() -> None:
    async def main():
        driver, backend, _s = _driver()  # geo DBs NOT configured by default
        rules = [
            RoutingRule(name="ads", matcher=RuleMatcher(domain_suffixes=["ads.example"]),
                        action=RuleAction.BLOCK, priority=10),
            RoutingRule(name="process", matcher=RuleMatcher(process_names=["telegram"]),
                        action=RuleAction.ROUTE_TO, outbound="wg-up", priority=20),
            RoutingRule(name="geo", matcher=RuleMatcher(geoips=["ir"]),
                        action=RuleAction.BLOCK, priority=30),
            RoutingRule(name="rewrite", matcher=RuleMatcher(domains=["a.com"]),
                        action=RuleAction.REDIRECT, redirect_to="127.0.0.1:8080", priority=40),
            RoutingRule(name="fakes", matcher=RuleMatcher(domains=["b.com"]),
                        action=RuleAction.FAKE_DNS, priority=50),
        ]
        report = await driver.deploy_routing_rules(rules, RouteContext(available_outbounds=["wg-up"]))

        # applied: ads (reject) + process (native process_name)
        assert set(report.applied) == {"ads", "process"}
        rendered = backend.configs[-1]["route"]["rules"]
        assert rendered[0] == {"protocol": "dns", "action": "hijack-dns"}  # built-in DNS interception first
        assert rendered[1] == {"action": "reject", "domain_suffix": ["ads.example"]}
        assert rendered[2]["process_name"] == ["telegram"] and rendered[2]["outbound"] == "wg-up"

        # reported, never silently dropped
        gaps = {u.rule: u.reason for u in report.unsupported}
        assert set(gaps) == {"geo", "rewrite", "fakes"}
        assert "geoip_db" in gaps["geo"]
        assert "inbound type" in gaps["rewrite"]
        assert "fakeip" in gaps["fakes"]

    asyncio.run(main())


def test_routing_route_to_unknown_outbound_is_reported() -> None:
    async def main():
        driver, _b, _s = _driver()
        rule = RoutingRule(name="chain", matcher=RuleMatcher(domains=["x.com"]),
                           action=RuleAction.ROUTE_TO, outbound="ghost")
        report = await driver.deploy_routing_rules([rule], RouteContext(available_outbounds=[]))
        assert report.applied == [] and report.unsupported[0].fields == ["outbound"]

    asyncio.run(main())


def test_outbound_translation_native_set_and_gaps() -> None:
    async def main():
        driver, backend, _s = _driver()
        outbounds = [
            Outbound(name="up-socks", kind=OutboundKind.SOCKS,
                     settings={"server": "127.0.0.1", "server_port": 9999,
                               "username": "u", "password": "p"}),
            Outbound(name="up-wg", kind=OutboundKind.WIREGUARD,
                     settings={"server": "10.0.0.1", "server_port": 51820,
                               "private_key": "PRIV", "peer_public_key": "PUB",
                               "local_address": ["10.0.0.2/32"], "reserved": [1, 2, 3]}),
            Outbound(name="up-hy2", kind=OutboundKind.HYSTERIA2,
                     settings={"server": "hy.example", "server_port": 443,
                               "password": "pw", "sni": "cdn.example"}),
            Outbound(name="up-ovpn", kind=OutboundKind.OPENVPN,
                     settings={"server": "ovpn.example", "server_port": 1194}),
            Outbound(name="sink", kind=OutboundKind.BLOCK, settings={}),
            Outbound(name="bad-socks", kind=OutboundKind.SOCKS,
                     settings={"server": "127.0.0.1"}),  # missing port -> reported
        ]
        report = await driver.deploy_outbounds(outbounds)

        assert set(report.applied) == {"up-socks", "up-wg", "up-hy2"}
        native = {o["tag"]: o for o in backend.configs[-1]["outbounds"]}
        assert native["up-socks"]["username"] == "u" and native["up-socks"]["version"] == "5"
        assert native["up-wg"]["peer_public_key"] == "PUB" and native["up-wg"]["reserved"] == [1, 2, 3]
        assert native["up-hy2"]["tls"]["server_name"] == "cdn.example"

        gaps = {u.name: u.reason for u in report.unsupported}
        assert set(gaps) == {"up-ovpn", "sink", "bad-socks"}
        assert "openvpn" in gaps["up-ovpn"]
        assert "action=block" in gaps["sink"]
        assert "server_port" in gaps["bad-socks"]

    asyncio.run(main())


def test_chain_listener_lifecycle() -> None:
    async def main():
        driver, backend, _s = _driver()
        assert await driver.get_chain_endpoints() == []
        ep = await driver.ensure_chain_listener("socks", 40001)
        assert (ep.host, ep.port, ep.protocol) == ("127.0.0.1", 40001, "socks")
        listeners = [i for i in backend.configs[-1]["inbounds"] if i["tag"] == "zg-chain-socks-40001"]
        assert listeners and listeners[0]["listen_port"] == 40001
        # idempotent + visible
        assert await driver.ensure_chain_listener("socks", 40001) == ep
        assert len(await driver.get_chain_endpoints()) == 1
        # wireguard cannot be a chain *listener*
        try:
            await driver.ensure_chain_listener("wireguard", 40002)
            raise AssertionError("must reject non-proxy chain listeners")
        except CoreError:
            pass

    asyncio.run(main())


def test_build_client_config_payload_and_redaction() -> None:
    async def main():
        driver, _b, _s = _driver(settings={"advertise_host": "203.0.113.7"})
        cfg = await driver.build_client_config(_vless(settings={"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision"}))
        outbound = cfg.payload["outbounds"][0]
        assert outbound["server"] == "203.0.113.7"
        assert outbound["server_port"] == 10001
        assert outbound["flow"] == "xtls-rprx-vision"
        blob = repr(cfg) + repr(cfg.public_view())
        assert "203.0.113.7" not in blob and "b831381d" not in blob

    asyncio.run(main())


def test_build_client_config_uses_delivery_context_public_host() -> None:
    async def main():
        from app.cores.delivery import DeliveryContext

        driver, _backend, _stats = _driver(settings={"advertise_host": ""})
        cfg = await driver.build_client_config(
            _vless(settings={"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}),
            DeliveryContext(public_host="vpn.example.test"),
        )
        assert cfg.payload["outbounds"][0]["server"] == "vpn.example.test"

    asyncio.run(main())


def test_lifecycle_status_AND_logs() -> None:
    async def main():
        driver, backend, _s = _driver()
        assert (await driver.status()).state == CoreState.STOPPED
        await driver.start()
        assert backend.started == 1 and (await driver.status()).state == CoreState.RUNNING
        status = await driver.status()
        assert status.core_version == "1.11.4" and status.metrics.memory_bytes == 51_000_000
        assert [l async for l in driver.get_logs(tail=1)] == ["sing-box log 0"]
        await driver.stop()
        assert backend.stopped == 1

    asyncio.run(main())



def test_stats_block_rendered_with_user_list() -> None:
    async def run() -> None:
        driver, backend, _ = _driver()
        await driver.create_account(_vless())
        await driver.create_account(UserAccount(
            user_id=2, username="bob", account_id="2.bob", protocol="trojan",
            settings={"password": "pw"}))
        experimental = backend.configs[-1]["experimental"]
        api = experimental["v2ray_api"]
        assert api["listen"] == "127.0.0.1:19091"
        assert api["stats"]["enabled"] is True
        assert api["stats"]["users"] == ["1.alice", "2.bob"]
        assert "vless-in" in api["stats"]["inbounds"]

        # stats can be off while the loopback Clash API remains available for
        # exact source-IP observation/connection termination.
        driver2, backend2, _ = _driver({"stats_enabled": False})
        await driver2.create_account(_vless())
        assert "v2ray_api" not in backend2.configs[-1]["experimental"]
        assert "clash_api" in backend2.configs[-1]["experimental"]

    asyncio.run(run())


def test_usage_accounting_deltas_and_missing_user_guard() -> None:
    async def run() -> None:
        driver, _b, stats = _driver()
        await driver.create_account(_vless())
        stats.counters = {"1.alice": (3000, 5000), "9.ghost": (999, 999)}

        first = await driver.get_usage()
        assert len(first) == 1  # ghost counters never billed
        rec = first[0]
        assert (rec.uplink_bytes, rec.downlink_bytes) == (3000, 5000)

        stats.counters = {"1.alice": (4000, 5000)}
        second = await driver.get_usage()
        assert (second[0].uplink_bytes, second[0].downlink_bytes) == (1000, 0)

        # core restart (counters reset): bytes already present in the new
        # generation are real, non-negative usage and must not be lost.
        stats.counters = {"1.alice": (50, 10)}
        third = await driver.get_usage()
        assert (third[0].uplink_bytes, third[0].downlink_bytes) == (50, 10)

    asyncio.run(run())


def test_stats_outage_surfaces_as_degraded_health() -> None:
    async def run() -> None:
        from app.cores.types import HealthStatus

        driver, backend, stats = _driver(running=True)
        await driver.create_account(_vless())
        stats.counters = {"1.alice": (10, 10)}
        await driver.get_usage()  # healthy read clears any previous error

        stats.fails = 1
        try:
            await driver.get_usage()
            raise AssertionError("get_usage must surface stats failures")
        except CoreError:
            pass
        status = await driver.status()
        assert status.health == HealthStatus.DEGRADED
        assert "unreachable" in (status.message or "")

        stats.counters = {"1.alice": (20, 20)}  # recovery clears degradation
        await driver.get_usage()
        status = await driver.status()
        assert status.health == HealthStatus.HEALTHY

    asyncio.run(run())


def test_online_detection_counter_delta_heuristic() -> None:
    async def run() -> None:
        driver, _b, stats = _driver()
        await driver.create_account(_vless())
        stats.counters = {"1.alice": (100, 100)}
        assert await driver.get_online_devices() == []     # baseline poll: no growth yet
        stats.counters = {"1.alice": (250, 100)}           # grew → online
        sessions = await driver.get_online_devices()
        assert len(sessions) == 1
        assert sessions[0].account_id == "1.alice"
        assert sessions[0].ip is None                      # API exposes no IPs: reported honestly
        assert await driver.get_online_devices() == []     # no further growth → offline

    asyncio.run(run())


def _run_all() -> None:
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except BaseException:
            failed += 1
            print(f"  FAIL  {name}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} tests passed")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    _run_all()


# --------------------------------------------------------------------- #
# StatsService dialect negotiation: sing-box >= 1.12 serves the
# stats API as v2ray.core.app.stats.command.StatsService, xray/<=1.11 as
# xray.app.stats.command.StatsService — the client must serve both.
# --------------------------------------------------------------------- #
def test_stats_source_negotiates_v2ray_core_dialect() -> None:
    """gRPC UNIMPLEMENTED on the xray dialect must fall through to the
    v2ray.core dialect (the wire-identical sing-box >= 1.12 name)."""
    import grpc
    from xray_api.proto.app.stats.command import command_pb2

    from app.cores.drivers.singbox.backend import V2RayStatsSource

    called: list[str] = []

    class _FakeUnary:
        def __init__(self, path: str):
            self._path = path
        def __call__(self, request, timeout=None):
            called.append(self._path)
            if self._path.startswith("/xray.app."):
                err = grpc.RpcError("unknown service xray.app.stats.command.StatsService")
                err.code = lambda: grpc.StatusCode.UNIMPLEMENTED  # type: ignore[attr-defined]
                err.details = lambda: "unknown service xray..."  # type: ignore[attr-defined]
                raise err
            stat = command_pb2.Stat(name="user>>>u1>>>traffic>>>downlink", value=2048)
            return command_pb2.QueryStatsResponse(stat=[stat])

    class _FakeChannel:
        def unary_unary(self, path, request_serializer=None, response_deserializer=None):
            return _FakeUnary(path)
        def close(self):
            pass

    src = V2RayStatsSource("127.0.0.1:19091")
    import unittest.mock as mock
    with mock.patch("grpc.insecure_channel", lambda target: _FakeChannel()):
        counters = src.query_user_counters()
    assert counters == {"u1": (0, 2048)}
    assert src._dialect == "v2ray.core.app.stats.command.StatsService"
    assert called[0] == "/xray.app.stats.command.StatsService/QueryStats"


def test_stats_source_when_no_dialect_matches_error_names_both() -> None:
    import grpc

    from app.cores.drivers.singbox.backend import V2RayStatsSource

    class _FakeUnary:
        def __init__(self, path: str):
            self._path = path
        def __call__(self, request, timeout=None):
            err = grpc.RpcError(f"unknown service {self._path}")
            err.code = lambda: grpc.StatusCode.UNIMPLEMENTED  # type: ignore[attr-defined]
            err.details = lambda: "unknown"  # type: ignore[attr-defined]
            raise err

    class _FakeChannel:
        def unary_unary(self, path, request_serializer=None, response_deserializer=None):
            return _FakeUnary(path)
        def close(self):
            pass

    src = V2RayStatsSource("127.0.0.1:19091")
    import unittest.mock as mock
    with mock.patch("grpc.insecure_channel", lambda target: _FakeChannel()):
        try:
            src.query_user_counters()
            raise AssertionError("must fail when no dialect is served")
        except CoreError as exc:
            assert "xray.app.stats.command.StatsService" in str(exc)
            assert "v2ray.core.app.stats.command.StatsService" in str(exc)


def _shadowtls(**over) -> UserAccount:
    base = dict(user_id=5, username="erin", account_id="5.erin",
                protocol="shadowtls", settings={"password": "outer-secret"})
    base.update(over)
    return UserAccount(**base)


def test_shadowtls_listed_in_core_catalog_protocols() -> None:
    assert "shadowtls" in SingBoxDriver.metadata.protocols


def test_singbox_shadowtls_two_layer_render_and_delivery(tmp_path) -> None:
    """Outer shadowtls (zg-st: name) + inner Shadowsocks (account_id name,
    no listen socket). Exactly one stats identity: the account_id."""
    async def run():
        driver, backend, _ = _driver(
            {"advertise_host": "203.0.113.7", "work_dir": str(tmp_path)})
        account = _shadowtls(settings={})  # provisioning mints outer pw
        await driver.create_account(account)
        minted = account.settings["password"]
        assert minted
        cfg = backend.configs[-1]
        outer = _inbound(cfg, "shadowtls-in")
        inner = _inbound(cfg, "zg-st-inner-shadowtls-in")
        assert outer["type"] == "shadowtls" and outer["version"] == 3
        assert outer["listen_port"] == 8448
        assert outer["handshake"] == {"server": "www.microsoft.com",
                                      "server_port": 443}
        assert outer["strict_mode"] is True
        assert outer["detour"] == "zg-st-inner-shadowtls-in"
        assert outer["users"] == [{"name": "zg-st:5.erin", "password": minted}]
        assert inner["type"] == "shadowsocks"
        assert inner["method"] == "chacha20-ietf-poly1305"
        assert "password" not in inner  # users only, no shared secret
        assert "listen" not in inner and "listen_port" not in inner
        assert inner["users"][0]["name"] == "5.erin"
        assert inner["users"][0]["password"] != minted
        # stats: account once, outer inbound excluded, inner included
        api = cfg["experimental"]["v2ray_api"]
        assert api["stats"]["users"].count("5.erin") == 1
        assert "zg-st:5.erin" not in api["stats"]["users"]
        assert "shadowtls-in" not in api["stats"]["inbounds"]
        assert "zg-st-inner-shadowtls-in" in api["stats"]["inbounds"]

        profile = await driver.describe_delivery(account)
        link = next(a.content for a in profile.sections[0].artifacts
                    if getattr(a.kind, "value", a.kind) == "link")
        assert link.startswith("ss://")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
        plugin = q["plugin"][0]
        assert plugin.startswith("shadow-tls;host=www.microsoft.com;")
        assert f"password={minted}" in plugin and plugin.endswith("version=3")
        notes = [a.note for a in profile.sections[0].artifacts
                 if getattr(a.kind, "value", a.kind) == "note"]
        assert any("v2rayNG" in (n or "") for n in notes)

        items = await driver.client_config_items(account)
        outbounds = items[0].payload["outbounds"]
        assert [o["type"] for o in outbounds] == ["shadowsocks", "shadowtls"]
        assert outbounds[0]["detour"] == outbounds[1]["tag"]
        assert outbounds[1]["version"] == 3
        assert outbounds[1]["tls"]["server_name"] == "www.microsoft.com"
        # inner client password matches the listener's per-user password
        assert outbounds[0]["password"] == inner["users"][0]["password"]

    asyncio.run(run())


def test_singbox_shadowtls_studio_bootstrap_suspend_resume(tmp_path) -> None:
    async def run():
        driver, backend, stats = _driver({"work_dir": str(tmp_path)})
        await driver.apply_studio_document({"inbounds": [{
            "tag": "st-main", "protocol": "shadowtls",
            "listen": "0.0.0.0", "port": 443,
            "transport": "tcp", "security": "none",
            "handshake_host": "www.apple.com",
            "password": "listener-secret",
        }]})
        # bootstrap keeps both layers bound before any panel user
        outer = _inbound(backend.configs[-1], "st-main")
        assert outer["users"] == [{"name": "st-main",
                                   "password": "listener-secret"}]
        assert outer["handshake"]["server"] == "www.apple.com"
        inner = _inbound(backend.configs[-1], "zg-st-inner-st-main")
        assert inner["users"][0]["name"] == "zg-st-boot:st-main"

        await driver.create_account(_shadowtls())
        outer = _inbound(backend.configs[-1], "st-main")
        assert outer["users"] == [{"name": "zg-st:5.erin",
                                   "password": "outer-secret"}]
        inner = _inbound(backend.configs[-1], "zg-st-inner-st-main")
        assert inner["users"][0]["name"] == "5.erin"

        # usage folds once from the inner identity
        stats.counters = {"5.erin": (1000, 4000)}
        recs = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in recs] == [(1000, 4000)]

        # suspend: both layers lose the user (bootstrap returns)
        await driver.suspend_account("5.erin")
        outer = _inbound(backend.configs[-1], "st-main")
        assert outer["users"] == [{"name": "st-main",
                                   "password": "listener-secret"}]
        inner = _inbound(backend.configs[-1], "zg-st-inner-st-main")
        assert inner["users"][0]["name"] == "zg-st-boot:st-main"

        await driver.resume_account(_shadowtls())
        outer = _inbound(backend.configs[-1], "st-main")
        assert outer["users"][0]["name"] == "zg-st:5.erin"

    asyncio.run(run())


def test_singbox_shadowtls_rejects_bad_handshake_host(tmp_path) -> None:
    async def run():
        driver, _b, _s = _driver({"work_dir": str(tmp_path)})
        try:
            await driver.apply_studio_document({"inbounds": [{
                "tag": "st-bad", "protocol": "shadowtls", "port": 443,
                "transport": "tcp", "security": "none",
                "handshake_host": "https://www.apple.com/x",
                "password": "listener-secret",
            }]})
        except CoreError as exc:
            assert "handshake host" in str(exc)
        else:
            raise AssertionError("bad handshake host accepted")

    asyncio.run(run())


def _snell(**over) -> UserAccount:
    base = dict(user_id=6, username="frank", account_id="6.frank",
                protocol="snell", settings={"password": "userkey-secret"})
    base.update(over)
    return UserAccount(**base)


def test_snell_listed_in_core_catalog_protocols() -> None:
    assert "snell" in SingBoxDriver.metadata.protocols


def test_singbox_snell_derived_render_and_delivery(tmp_path) -> None:
    """Derived snell-in: v5, server PSK persisted, users {name=account_id,
    userkey}; stats identity exactly the account_id; snell:// link and
    sing-box outbound carry psk+userkey."""
    async def run():
        driver, backend, _ = _driver(
            {"advertise_host": "203.0.113.7", "work_dir": str(tmp_path)})
        backend.version = lambda: "1.14.8"
        account = _snell(settings={})  # provisioning mints the userkey
        await driver.create_account(account)
        minted = account.settings["password"]
        assert minted
        ib = _inbound(backend.configs[-1], "snell-in")
        assert ib["type"] == "snell" and ib["version"] == 5
        assert ib["listen_port"] == 8449
        assert ib["psk"] and ib["psk"] != minted
        assert ib["users"] == [{"name": "6.frank", "userkey": minted}]
        assert "obfs_mode" not in ib
        api = backend.configs[-1]["experimental"]["v2ray_api"]
        assert api["stats"]["users"].count("6.frank") == 1
        assert "snell-in" in api["stats"]["inbounds"]
        # PSK is stable across renders (persisted under work_dir)
        assert driver._snell_server_psk() == ib["psk"]

        profile = await driver.describe_delivery(account)
        link = next(a.content for a in profile.sections[0].artifacts
                    if getattr(a.kind, "value", a.kind) == "link")
        assert link.startswith("snell://")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
        assert q["version"] == ["5"] and q["userkey"] == [minted]
        notes = [a.note for a in profile.sections[0].artifacts
                 if getattr(a.kind, "value", a.kind) == "note"]
        assert any("Clash/mihomo" in (n or "") for n in notes)

        items = await driver.client_config_items(account)
        outbound = items[0].payload["outbounds"][0]
        assert outbound["type"] == "snell" and outbound["version"] == 4
        assert outbound["psk"] == ib["psk"]
        assert outbound["userkey"] == minted

    asyncio.run(run())


def test_singbox_snell_studio_bootstrap_suspend_resume(tmp_path) -> None:
    async def run():
        driver, backend, stats = _driver({"work_dir": str(tmp_path)})
        backend.version = lambda: "1.14.8"
        await driver.apply_studio_document({"inbounds": [{
            "tag": "snell-main", "protocol": "snell",
            "listen": "0.0.0.0", "port": 8449,
            "transport": "tcp", "security": "none",
            "password": "server-psk", "obfs_mode": "http",
            "obfs_host": "www.bing.com",
        }]})
        ib = _inbound(backend.configs[-1], "snell-main")
        assert ib["psk"] == "server-psk" and ib["obfs_mode"] == "http"
        # bootstrap user holds multi-user mode (never psk-only open)
        assert len(ib["users"]) == 1
        assert ib["users"][0]["name"] == "snell-main"
        assert ib["users"][0]["userkey"] not in ("", "server-psk")

        await driver.create_account(_snell())
        ib = _inbound(backend.configs[-1], "snell-main")
        assert ib["users"] == [{"name": "6.frank",
                                "userkey": "userkey-secret"}]

        stats.counters = {"6.frank": (2000, 8000)}
        recs = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in recs] == [(2000, 8000)]

        await driver.suspend_account("6.frank")
        ib = _inbound(backend.configs[-1], "snell-main")
        assert [u["name"] for u in ib["users"]] == ["snell-main"]

        await driver.resume_account(_snell())
        ib = _inbound(backend.configs[-1], "snell-main")
        assert ib["users"] == [{"name": "6.frank",
                                "userkey": "userkey-secret"}]

    asyncio.run(run())


def test_singbox_snell_refused_on_old_binary_and_bad_obfs(tmp_path) -> None:
    async def run():
        driver, backend, _ = _driver({"work_dir": str(tmp_path)})
        # fake backend reports 1.11.4 — snell must refuse honestly
        try:
            await driver.create_account(_snell())
        except CoreError as exc:
            assert "1.14" in str(exc)
        else:
            raise AssertionError("snell accepted on sing-box 1.11.4")

        backend.version = lambda: "1.14.8"
        try:
            await driver.apply_studio_document({"inbounds": [{
                "tag": "snell-bad", "protocol": "snell", "port": 8449,
                "transport": "tcp", "security": "none",
                "password": "server-psk", "obfs_mode": "tls",
            }]})
        except CoreError as exc:
            assert "obfs_mode" in str(exc)
        else:
            raise AssertionError("tls obfs accepted for snell v5")

    asyncio.run(run())


def test_singbox_resume_with_empty_settings_keeps_credentials(tmp_path) -> None:
    """Platform resume passes settings={} — stored credentials must
    survive (live bug: resume failed with KeyError 'password')."""
    async def run():
        driver, backend, _ = _driver({"work_dir": str(tmp_path)})
        backend.version = lambda: "1.14.8"
        await driver.create_account(_snell())
        await driver.suspend_account("6.frank")
        await driver.resume_account(_snell(settings={}))
        ib = _inbound(backend.configs[-1], "snell-in")
        assert ib["users"] == [{"name": "6.frank",
                                "userkey": "userkey-secret"}]

    asyncio.run(run())
