"""Rebecca remaining-gaps batch: rollback/sponsor/rules/search/insights/
speeds/haproxy-config/outsub-parse/per-admin-domain."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.persistence.base import Base, create_session_factory
from app.persistence.models import (AdminModel, IPActivityModel, NodeModel,
                                   UsageRecordModel, UserModel)


@pytest.fixture()
def runtime(tmp_path):
    sf = create_session_factory(f"sqlite:///{tmp_path / 'gaps.db'}")
    Base.metadata.create_all(sf.kw["bind"])
    now = datetime.now(timezone.utc)
    with sf() as s:
        s.add_all([
            AdminModel(id=1, username="owner", password_hash="x",
                       is_sudo=True),
            AdminModel(id=2, username="rep1", password_hash="x"),
            UserModel(id=1, username="alice", status="active", admin_id=2),
            UserModel(id=2, username="bob smith", status="active",
                      admin_id=2, note="VIP gaming"),
            NodeModel(id=1, name="ams1", address="1.2.3.4", status="error",
                      last_error="boom"),
        ])
        s.flush()
        s.add_all([
            IPActivityModel(source_key="k1", user_id=1, ip="5.6.7.8",
                            core_id="xray", node_id=1, first_seen=now,
                            active_since=now, last_seen=now),
            IPActivityModel(source_key="k2", user_id=2, ip="5.6.7.8",
                            core_id="sing-box", node_id=None, first_seen=now,
                            active_since=now, last_seen=now),
            UsageRecordModel(user_id=1, core_id="xray", account_id="alice",
                             uplink_bytes=1_000_000, downlink_bytes=9_000_000,
                             recorded_at=now - timedelta(minutes=1)),
        ])
        s.commit()
    kv_store: dict = {}

    class KV:
        async def get_value(self, key):
            return kv_store.get(key)

        async def set_value(self, key, value):
            kv_store[key] = value

    class Cipher:
        pass

    class OM:
        def list(self):
            return []

        def unregister(self, name):
            pass

        def register(self, ob):
            pass

    return SimpleNamespace(session_factory=sf, kv=KV(), kv_store=kv_store,
                           cipher=Cipher(), outbound_manager=OM(),
                           database_url=f"sqlite:///{tmp_path / 'gaps.db'}")


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


def test_snapshot_rollback_roundtrip(runtime):
    from app.platform.rebecca_gaps import (capture_snapshot, list_snapshots,
                                           rollback_snapshot)
    run(runtime.kv.set_value("sponsor.items.v1", [{"title": "old"}]))
    snap = run(capture_snapshot(runtime, "sponsor", "test"))
    run(runtime.kv.set_value("sponsor.items.v1", [{"title": "new"}]))
    out = run(rollback_snapshot(snap["id"], runtime=runtime))
    assert out["ok"] is True
    assert run(runtime.kv.get_value("sponsor.items.v1")) == [{"title": "old"}]
    items = run(list_snapshots(runtime=runtime))["items"]
    assert any(i["status"] == "undone" for i in items)
    with pytest.raises(Exception):
        run(rollback_snapshot(snap["id"], runtime=runtime))


def test_sponsor_window_and_crud(runtime):
    from app.platform.rebecca_gaps import (SponsorBody, _in_window,
                                           sponsor_create, sponsor_delete,
                                           sponsor_list)
    item = run(sponsor_create(SponsorBody(
        title="تبلیغ", image_url="https://x/y.png",
        window_start="00:00", window_end="23:59"), runtime=runtime))
    out = run(sponsor_list(runtime=runtime))
    assert len(out["active"]) == 1
    assert _in_window({"window_start": "23:00", "window_end": "01:00"},
                      datetime(2026, 1, 1, 0, 30)) is True
    assert _in_window({"window_start": "10:00", "window_end": "12:00"},
                      datetime(2026, 1, 1, 13, 0)) is False
    run(sponsor_delete(item["id"], runtime=runtime))
    assert run(sponsor_list(runtime=runtime))["items"] == []


def test_searchmatch_and_advanced_search(runtime):
    from app.platform.rebecca_gaps import advanced_search, searchmatch
    assert searchmatch("Bob Smith", "smith")
    assert not searchmatch("Bob Smith", "SMITH", match_case=True)
    assert searchmatch("bob smith", "smith", whole_word=True)
    assert not searchmatch("bobsmith", "smith", whole_word=True)
    out = run(advanced_search(q="vip", runtime=runtime))
    assert [u["username"] for u in out["results"]["users"]] == ["bob smith"]
    out = run(advanced_search(q="ams1", runtime=runtime))
    assert out["results"]["nodes"][0]["name"] == "ams1"


def test_access_insights(runtime):
    from app.platform.rebecca_gaps import access_insights
    out = run(access_insights(runtime=runtime))
    assert out["unique_ips"] == 1 and out["unique_users"] == 2
    assert len(out["shared_ips"]) == 1
    assert out["by_core"] == {"xray": 1, "sing-box": 1}


def test_notification_rules_node_offline(runtime):
    from app.platform.rebecca_gaps import (evaluate_notification_rules,
                                           notification_rules)
    rules = run(notification_rules(runtime=runtime))["items"]
    assert {r["key"] for r in rules} == {
        "admin_traffic", "admin_expiry", "admin_users_limit", "node_offline"}
    out = run(evaluate_notification_rules(runtime, force=True))
    assert any(f["rule"] == "node_offline" for f in out["fired"])
    # dedupe: second forced eval does not re-fire within 24h
    out2 = run(evaluate_notification_rules(runtime, force=True))
    assert not any(f["rule"] == "node_offline" for f in out2["fired"])
    notes = run(runtime.kv.get_value("admin.notifications.v1"))
    assert notes and notes[-1]["rule"] == "node_offline"


def test_speeds_breakdown_admin(runtime):
    from app.platform.rebecca_gaps import speeds_breakdown
    out = run(speeds_breakdown(window_minutes=5, runtime=runtime))
    rep = next(a for a in out["admins"] if a["admin"] == "rep1")
    assert rep["window_bytes"] == 10_000_000
    assert rep["downlink_bps"] == int(9_000_000 * 8 / 300)


def test_haproxy_cfg_generation():
    from app.platform.rebecca_gaps import _haproxy_cfg
    cfg = _haproxy_cfg({"listen_port": 8443, "rules": [
        {"sni": "a.example.com", "backend_host": "127.0.0.1",
         "backend_port": 443}], "default_backend": "127.0.0.1:8444"})
    assert "bind *:8443" in cfg
    assert "req_ssl_sni -i a.example.com" in cfg
    assert "server s1 127.0.0.1:443" in cfg
    assert "default_backend be_default" in cfg


def test_outsub_parse_and_per_admin_domain(runtime):
    import base64

    from app.platform.rebecca_gaps import (_parse_outsub_payload,
                                           AdminDomainBody,
                                           admin_domains_put, admin_domain_for)
    links = "vless://u@h:443#x\ntrojan://p@h:443#y\n"
    assert len(_parse_outsub_payload(links)) == 2
    assert len(_parse_outsub_payload(
        base64.b64encode(links.encode()).decode())) == 2
    run(admin_domains_put(AdminDomainBody(
        admin="rep1", base_url="https://sub.rep.example.com"),
        runtime=runtime))
    # sync read goes through the settings table; seed it like SQLSettingsKV
    from app.persistence.models import SettingModel
    with runtime.session_factory() as s:
        s.add(SettingModel(key="subscription.admin_domains.v1",
                           value_json={"rep1": "https://sub.rep.example.com"}))
        s.commit()
    assert admin_domain_for(runtime, "rep1") == \
        "https://sub.rep.example.com"
    assert admin_domain_for(runtime, "nobody") is None


def test_wg_keypair_and_windscribe_parse(runtime):
    from app.platform.rebecca_gaps import _wg_keypair, windscribe_create, \
        WindscribeBody
    priv, pub = _wg_keypair()
    assert len(priv) == 44 and len(pub) == 44
    cfg = f"""[Interface]
PrivateKey = {priv}
Address = 10.0.0.2/32
DNS = 10.255.255.1
[Peer]
PublicKey = {pub}
Endpoint = wg.example.com:51820
AllowedIPs = 0.0.0.0/0
"""
    # _save_outbounds needs the real codec/manager; stub at module level
    import app.platform.admin_api as admin_api
    saved = {}

    async def fake_load(rt):
        return []

    async def fake_save(rt, obs):
        saved["obs"] = obs
        return obs
    orig_load, orig_save = admin_api._load_outbounds, admin_api._save_outbounds
    admin_api._load_outbounds, admin_api._save_outbounds = fake_load, fake_save
    try:
        out = run(windscribe_create(
            WindscribeBody(name="windscribe", wireguard_config=cfg),
            runtime=runtime))
    finally:
        admin_api._load_outbounds, admin_api._save_outbounds = \
            orig_load, orig_save
    assert out["kind"] == "wireguard"
    assert saved["obs"][0].settings["server"] == "wg.example.com"


def test_node_usage_reset(runtime):
    from app.persistence.models import UsageAggregateModel
    from app.platform.rebecca_gaps import node_usage_reset
    with runtime.session_factory() as s:
        s.add(UsageAggregateModel(dimension="node:1", uplink_bytes=100,
                                  downlink_bytes=200))
        s.commit()
    out = run(node_usage_reset(1, runtime=runtime))
    assert out["ok"] and out["before"]["node:1"]["down"] == 200
    with runtime.session_factory() as s:
        row = s.get(UsageAggregateModel, "node:1")
        assert row.uplink_bytes == 0 and row.downlink_bytes == 0
