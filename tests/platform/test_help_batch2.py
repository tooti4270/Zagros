"""help-batch2: remaining help-center limitations, closed.

Template sync expiry/non-Xray, routing CIDR/port-range/catch-all,
outbound auth-proving test, monitoring disconnect/block/device,
statistics range+export, support ticket store, application
edit/delete/ticket-auto-connect, studio history snapshots.
"""
from __future__ import annotations

import asyncio
import socket
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.persistence.base import Base, create_session_factory
from app.persistence.models import (
    AdminModel, CoreModel, NodeModel, SubscriptionDeviceModel,
    UsageRecordModel, UserModel,
)


@pytest.fixture()
def runtime(tmp_path):
    sf = create_session_factory(f"sqlite:///{tmp_path / 'batch2.db'}")
    Base.metadata.create_all(sf.kw["bind"])
    with sf() as s:
        s.add_all([
            AdminModel(id=1, username="owner", password_hash="x", is_sudo=True),
            UserModel(id=1, username="alice", status="active"),
            UserModel(id=2, username="bob", status="active"),
            NodeModel(id=7, name="edge-a", address="edge.invalid"),
            CoreModel(core_id="xray", enabled=True),
            CoreModel(core_id="sing-box", enabled=True),
        ])
        s.commit()

    class CoreManager:
        def list_cores(self):
            return ["xray", "sing-box"]

        def get(self, core_id):
            return SimpleNamespace(
                metadata=SimpleNamespace(name=core_id.title()))

    kv_store: dict = {}

    class KV:
        async def get_value(self, key):
            return kv_store.get(key)

        async def set_value(self, key, value):
            kv_store[key] = value

    return SimpleNamespace(session_factory=sf, core_manager=CoreManager(),
                           kv=KV(), kv_store=kv_store)


# ---------------------------------------------------------------- routing --
def test_routing_catch_all_cidr_and_port_range():
    from app.cores.routing.model import RoutingRule, RuleAction, RuleMatcher

    catch_all = RoutingRule(name="all", matcher=RuleMatcher(),
                            action=RuleAction.BLOCK)
    assert catch_all.matcher.is_empty()

    rule = RoutingRule(
        name="cidr-range",
        matcher=RuleMatcher(ip_cidrs=["1.2.3.0/24", "geoip:private"],
                            ports=[443], port_ranges=["1000-2000"]),
        action=RuleAction.ALLOW)
    assert rule.matcher.ip_cidrs == ["1.2.3.0/24"]
    assert rule.matcher.geoips == ["private"]  # normalized, not dropped
    assert rule.matcher.port_ranges == ["1000-2000"]

    with pytest.raises(ValueError):
        RoutingRule(name="bad", matcher=RuleMatcher(ip_cidrs=["nope/99"]),
                    action=RuleAction.ALLOW)
    with pytest.raises(ValueError):
        RoutingRule(name="bad2", matcher=RuleMatcher(port_ranges=["2000-1000"]),
                    action=RuleAction.ALLOW)


def test_routing_translators_emit_cidr_and_range():
    from app.cores.drivers.singbox.driver import SingBoxDriver
    from app.cores.drivers.xray.driver import XrayDriver
    from app.cores.routing.model import (
        RouteContext, RoutingRule, RuleAction, RuleMatcher)

    rule = RoutingRule(
        name="r", matcher=RuleMatcher(ip_cidrs=["1.2.3.0/24"],
                                      port_ranges=["1000-2000"]),
        action=RuleAction.BLOCK)
    ctx = RouteContext(available_outbounds=[])
    native, gap = XrayDriver.__new__(XrayDriver)._rule_to_native(rule, ctx)
    assert gap is None and native["ip"] == ["1.2.3.0/24"]
    assert native["port"] == "1000-2000"
    sb = SingBoxDriver.__new__(SingBoxDriver)
    sb.settings = {}
    native, gap = sb._rule_to_native(rule, ctx)
    assert gap is None and native["ip_cidr"] == ["1.2.3.0/24"]
    assert native["port_range"] == ["1000-2000"]
    # catch-all translates to an unconditional action rule on both
    catch = RoutingRule(name="all", matcher=RuleMatcher(),
                        action=RuleAction.BLOCK)
    native, gap = XrayDriver.__new__(XrayDriver)._rule_to_native(catch, ctx)
    assert gap is None and native["outboundTag"]
    native, gap = sb._rule_to_native(catch, ctx)
    assert gap is None and native == {"action": "reject"}


# ------------------------------------------------------- outbound auth test --
def _socks_server(*, accept: bool):
    """Tiny SOCKS5 that either connects to a local HTTP origin or refuses."""
    origin = socket.socket()
    origin.bind(("127.0.0.1", 0))
    origin.listen(5)
    origin_port = origin.getsockname()[1]

    def serve_origin():
        while True:
            try:
                conn, _ = origin.accept()
            except OSError:
                return
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            conn.close()

    threading.Thread(target=serve_origin, daemon=True).start()
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            try:
                conn.recv(3)
                conn.sendall(b"\x05\x00")
                head = conn.recv(4)
                atyp = head[3]
                if atyp == 3:
                    length = conn.recv(1)[0]
                    conn.recv(length + 2)
                elif atyp == 1:
                    conn.recv(6)
                if not accept:
                    conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                    conn.close()
                    continue
                upstream = socket.create_connection(("127.0.0.1", origin_port))
                conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                request = conn.recv(4096)
                upstream.sendall(request)
                conn.sendall(upstream.recv(4096))
                upstream.close()
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


def test_socks_probe_proves_or_refuses():
    from app.cores.outbounds.auth_probe import (
        AuthProbeError, socks5_http_probe)

    good = _socks_server(accept=True)
    rtt = socks5_http_probe(good, "http://probe.invalid/generate_204")
    assert rtt >= 0
    bad = _socks_server(accept=False)
    with pytest.raises(AuthProbeError):
        socks5_http_probe(bad, "http://probe.invalid/generate_204")


# -------------------------------------------------------------- monitoring --
def test_monitoring_device_column_and_block_unblock(runtime, monkeypatch):
    from app.platform import ip_limits
    from app.platform.monitoring import live_connections, publish_poll

    now = datetime.now(timezone.utc)
    with runtime.session_factory() as s:
        s.add(SubscriptionDeviceModel(
            user_id=1, device_hash="h" * 64, device_hint="hint-a",
            name="گوشی علی", platform="android", last_ip="198.51.100.9"))
        s.commit()
    asyncio.run(publish_poll(runtime, [{
        "user_id": 1, "core_id": "xray", "account_id": "a", "node_id": None,
        "ip": "198.51.100.9", "metadata": {},
    }], now=now, failed_sources=[], probed_sources=1, reset_after_seconds=15))
    rows = live_connections(runtime)["items"]
    assert rows[0]["device"] == "گوشی علی"
    assert rows[0]["device_source"] == "ip_match"

    # block/unblock without touching real nftables/nodes
    monkeypatch.setattr(ip_limits, "apply_firewall", lambda *a, **k: True)

    async def no_nodes(runtime_, bans):
        return 0

    async def no_ports(runtime_):
        return set(), set()

    monkeypatch.setattr(ip_limits, "_push_node_bans", no_nodes)
    monkeypatch.setattr(ip_limits, "managed_ports", no_ports)
    result = asyncio.run(ip_limits.manual_ban(
        runtime, user_id=1, ip="198.51.100.9", minutes=30))
    assert result["ban_id"] and result["firewall_ok"]
    assert ip_limits.list_bans(runtime, active_only=True)
    result = asyncio.run(ip_limits.manual_unban(
        runtime, user_id=1, ip="198.51.100.9"))
    assert result["removed"] == 1
    assert not ip_limits.list_bans(runtime, active_only=True)

    result = asyncio.run(ip_limits.disconnect_ip(runtime, ip="198.51.100.9"))
    assert result["snapshot_pruned"] == 1
    assert live_connections(runtime)["total"] == 0


# -------------------------------------------------------------- statistics --
def test_statistics_range_and_export(runtime):
    from app.platform.statistics import export_csv, overview, range_spec

    now = datetime.now(timezone.utc)
    with runtime.session_factory() as s:
        s.add_all([
            UsageRecordModel(user_id=1, core_id="xray", account_id="a", node_id=None,
                             uplink_bytes=100, downlink_bytes=200,
                             recorded_at=now - timedelta(hours=1)),
            UsageRecordModel(user_id=2, core_id="sing-box", account_id="b", node_id=7,
                             uplink_bytes=10, downlink_bytes=20,
                             recorded_at=now - timedelta(days=10)),
        ])
        s.commit()
    day = overview(runtime, range_spec("day", now=now))
    assert day["total_traffic_bytes"] == 300  # old row outside the range
    assert day["active_users"] == 1
    assert {r["core_id"] for r in day["traffic_by_core"]} == {"xray"}
    month = overview(runtime, range_spec("month", now=now))
    assert month["total_traffic_bytes"] == 330
    csv_text = export_csv(runtime, range_spec("month", now=now))
    assert "ترافیک بر اساس هسته" in csv_text and "xray" in csv_text
    assert "330" in csv_text


# ----------------------------------------------------------------- support --
def test_support_ticket_store_reply_status(runtime):
    from app.platform import admin_api

    ticket = asyncio.run(admin_api._support_ticket_record(
        runtime, ticket_type="bug", subject="خرابی", message="متن",
        remote_id="R1", sent=True))
    listed = asyncio.run(admin_api.support_tickets_list(runtime=runtime))
    assert listed["tickets"][0]["id"] == ticket["id"]
    assert listed["tickets"][0]["status"] == "open"

    async def fake_forward(**kwargs):
        return {"ticket_id": "R2"}

    original = admin_api._forward_ticket_to_bot
    admin_api._forward_ticket_to_bot = fake_forward
    try:
        out = asyncio.run(admin_api.support_ticket_reply(
            ticket["id"], admin_api.SupportReplyBody(message="پاسخ"),
            runtime=runtime))
    finally:
        admin_api._forward_ticket_to_bot = original
    assert out["sent"] is True
    assert out["ticket"]["messages"][-1]["text"] == "پاسخ"

    out = asyncio.run(admin_api.support_ticket_status(
        ticket["id"], admin_api.SupportStatusBody(status="closed"),
        runtime=runtime))
    assert out["ticket"]["status"] == "closed"


# ------------------------------------------------------------- applications --
def test_application_edit_delete_and_ticket_auto_connect(runtime):
    from app.applicationapi.repository import ApplicationAuthRepository
    from app.persistence.cipher import SecretsCipher

    repo = ApplicationAuthRepository(
        runtime.session_factory, SecretsCipher(b"k" * 32), b"i" * 32)
    created = repo.create_application(
        owner_admin_id=1, name="اپ من",
        api_base_url="https://example.com", default_lang="fa", branding={})
    public_id = created["application_id"]

    updated = repo.update_application(
        application_public_id=public_id, name="اپ جدید",
        api_base_url="https://example.org", default_lang="en")
    assert updated["changed"] == ["api_base_url", "default_lang", "name"]
    detail = repo.get_application(public_id)
    assert detail["name"] == "اپ جدید"
    assert detail["api_base_url"] == "https://example.org"

    # ticket for a user who was NEVER connected: auto-connect, not refuse
    ticket = repo.issue_activation_ticket(
        application_public_id=public_id, user_id=2, ttl_seconds=600)
    assert ticket["activation_ticket"]
    with runtime.session_factory() as s:
        user = s.get(UserModel, 2)
        assert user.access_mode == "application"
    grants = repo.application_grants(public_id)
    assert [g["user_id"] for g in grants] == [2]

    deleted = repo.delete_application(application_public_id=public_id)
    assert deleted["name"] == "اپ جدید"
    assert repo.get_application(public_id) is None
    assert repo.list_applications() == []


# ------------------------------------------------------------------- studio --
def test_studio_history_snapshot_and_restore(runtime):
    from app.platform import routers

    docs = {"xray": {"inbounds": [{"tag": "a"}]}}

    class Studio:
        async def get_document(self, core_id, driver=None):
            return docs[core_id]

        async def apply_operations(self, driver, operations, materialize=None):
            docs["xray"] = operations[0].value
            return SimpleNamespace(valid=True, errors=[], document=docs["xray"],
                                   model_dump=lambda: {"valid": True})

    runtime.studio = Studio()
    runtime.core_manager.get = lambda core_id: SimpleNamespace(id=core_id)
    routers._driver_or_404 = lambda rt, core_id: SimpleNamespace(id=core_id)

    async def fake_committed(rt, core_id, result):
        return {"ok": True}

    original = routers._respond_committed
    routers._respond_committed = fake_committed
    try:
        asyncio.run(routers._studio_snapshot(
            runtime, "xray", None, "قبل از اعمال"))
        docs["xray"] = {"inbounds": []}  # operator wiped inbounds
        history = asyncio.run(routers.studio_history("xray", runtime=runtime))
        entry_id = history["history"][0]["id"]
        asyncio.run(routers.studio_history_restore(
            "xray", entry_id, runtime=runtime))
    finally:
        routers._respond_committed = original
    assert docs["xray"] == {"inbounds": [{"tag": "a"}]}
