"""Rebecca full-comparison batch: activity/notifications/notes/etc."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from app.persistence.base import Base, create_session_factory
from app.persistence.models import AuditLogModel


@pytest.fixture()
def runtime(tmp_path):
    sf = create_session_factory(f"sqlite:///{tmp_path / 'act.db'}")
    Base.metadata.create_all(sf.kw["bind"])
    with sf() as s:
        s.add_all([
            AuditLogModel(actor="owner", action="user.create", target="alice"),
            AuditLogModel(actor="rep1", action="user.delete", target="bob"),
        ])
        s.commit()
    kv_store: dict = {}

    class KV:
        async def get_value(self, key):
            return kv_store.get(key)

        async def set_value(self, key, value):
            kv_store[key] = value

    class CM:
        def list_cores(self):
            return ["xray"]

        def get_settings(self, core_id):
            return {"assets_path": str(tmp_path / "assets")}

    return SimpleNamespace(session_factory=sf, kv=KV(), kv_store=kv_store,
                           core_manager=CM(),
                           database_url=f"sqlite:///{tmp_path / 'act.db'}")


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


def test_recent_actions_search(runtime):
    from app.platform.activity_api import recent_actions
    out = run(recent_actions(q="alice", runtime=runtime))
    assert out["total"] == 1
    assert out["items"][0]["action"] == "user.create"
    assert out["items"][0]["rollback_status"] == "unsupported"


def test_notifications_flow(runtime):
    from app.platform.activity_api import (
        NotificationBody, list_notifications, read_all_notifications,
        send_notification)
    note = run(send_notification(
        NotificationBody(title="سلام", body="متن", recipients=[]),
        runtime=runtime))
    out = run(list_notifications(runtime=runtime))
    assert out["unread"] == 1 and out["items"][0]["id"] == note["id"]
    run(read_all_notifications(runtime=runtime))
    assert run(list_notifications(runtime=runtime))["unread"] == 0


def test_entity_notes_labels(runtime):
    from app.platform.activity_api import (
        EntityNoteBody, list_entity_notes, put_entity_note)
    run(put_entity_note(EntityNoteBody(
        entity_type="user", entity_key="alice", note="مشتری VIP",
        labels=["VIP", "Gaming"]), runtime=runtime))
    out = run(list_entity_notes(q="vip", runtime=runtime))
    assert len(out["items"]) == 1
    assert out["items"][0]["labels"] == ["gaming", "vip"]
    with pytest.raises(Exception):
        run(put_entity_note(EntityNoteBody(
            entity_type="bogus", entity_key="x"), runtime=runtime))


def test_route_test(runtime):
    from app.cores.routing.model import RoutingRule
    rule = RoutingRule(name="ir-direct", action="allow",
                       matcher={"domain_suffixes": ["ir"]}, priority=10)
    runtime.kv_store["routing.rules"] = [rule.model_dump(mode="json")]
    # _load_rules key discovery: fall back to whatever admin_api uses
    from app.platform import admin_api
    runtime.kv_store[admin_api._RULES_KEY] = [rule.model_dump(mode="json")]
    from app.platform.activity_api import RouteTestBody, routing_route_test
    out = run(routing_route_test(RouteTestBody(domain="example.ir"),
                                 runtime=runtime))
    assert out["matched_rule"] == "ir-direct"
    out2 = run(routing_route_test(RouteTestBody(domain="example.com"),
                                  runtime=runtime))
    assert out2["matched_rule"] is None


def test_geo_status_and_errors(runtime):
    from app.platform.activity_api import geo_status, record_request_error, request_errors
    out = run(geo_status(runtime=runtime))
    assert out["files"]["geoip.dat"]["exists"] is False
    run(record_request_error(runtime, method="GET", path="/x", status=500))
    errs = run(request_errors(runtime=runtime))
    assert errs["total"] == 1 and errs["items"][0]["status"] == 500


def test_perm_classification():
    from app.admin_permissions import classify_request
    assert classify_request("/api/zagros/activity/recent-actions", "GET")[0] == "monitoring"
    assert classify_request("/api/zagros/notifications", "POST") == ("support", "edit")
    assert classify_request("/api/zagros/geo/update", "POST") == ("cores", "edit")
    assert classify_request("/api/zagros/maintenance/info", "GET")[0] == "settings"
