"""Item 7: live host remark variables, rotation/wildcard, expired message."""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from app.portal.hostengine import (
    HostEntry,
    HostSettingsEngine,
    delivery_variables,
    render_host_remark,
    render_host_value,
    select_rotation,
)
from app.portal.models import PortalSettings, PortalUserView
from app.portal.service import PortalService, SubscriptionContext
from app.portal.settings_store import InMemorySettingsStore
from app.cores.delivery import (
    ArtifactKind,
    DeliveryArtifact,
    DeliveryProfile,
    DeliverySection,
)


def _user(status="active", **kw):
    expire = datetime.now(timezone.utc) + timedelta(days=10)
    return PortalUserView(
        user_id=7, username="test-user", status=status,
        used_bytes=1 * 1024**3, data_limit_bytes=10 * 1024**3,
        expire_at=expire, **kw)


def test_remark_variables_render_live():
    variables = delivery_variables(_user())
    out = render_host_remark(
        "{STATUS_EMOJI} {USERNAME} #{user_id} | {DATA_LEFT} | "
        "{DAYS_LEFT} | {JALALI_EXPIRE_DATE} | {STATUS_TEXT}", variables)
    assert "test-user" in out and "#7" in out
    assert "9" in out  # 9 GB left
    assert "{DATA_LEFT}" not in out and "{JALALI" not in out
    # Jalali year for a near-future expiry is 14xx, never Gregorian 20xx
    assert "14" in out.split("|")[-2]


def test_rotation_ttl_stable_then_rotates_and_wildcard():
    parts = ["a.example.com", "b.example.com", "c.example.com"]
    now = 1_700_000_000.0
    first = select_rotation(parts, "ttl", 60, "host|address", now=now)
    assert select_rotation(parts, "ttl", 60, "host|address",
                           now=now + 30) == first
    nxt = select_rotation(parts, "ttl", 60, "host|address", now=now + 60)
    assert nxt != first
    wild = render_host_value("edge-*.example.com", {})
    assert "*" not in wild and wild.startswith("edge-")
    assert render_host_value("edge-*.example.com", {}) != wild


def test_hostengine_expansion_uses_variables_and_ttl():
    profile = DeliveryProfile(core_id="singbox", sections=[DeliverySection(
        protocol="vless", title="t", engine="singbox", inbound_tag="in1",
        artifacts=[DeliveryArtifact(
            kind=ArtifactKind.LINK, label="old",
            content="vless://00000000-0000-0000-0000-000000000000@"
                    "old.example.com:443?type=tcp&security=none#old")])])
    entry = HostEntry(
        remark="{USERNAME} {DATA_LEFT} {DAYS_LEFT}d {JALALI_EXPIRE_DATE}",
        address="a.example.com,b.example.com",
        address_selection_mode="ttl", address_selection_ttl=3600)
    variables = delivery_variables(_user())
    out1 = HostSettingsEngine().expand(profile, {"in1": [entry]}, variables)
    out2 = HostSettingsEngine().expand(profile, {"in1": [entry]}, variables)
    link1 = out1.sections[0].artifacts[0].content
    assert link1 == out2.sections[0].artifacts[0].content  # TTL-stable
    assert "test-user" in out1.sections[0].artifacts[0].label


class _Provider:
    def __init__(self, ctx):
        self._ctx = ctx

    async def get_subscription_context(self, user_id):
        return self._ctx


@pytest.mark.asyncio
async def test_expired_user_gets_placeholder_not_empty():
    ctx = SubscriptionContext(user=_user(status="expired"), accounts=[])
    svc = PortalService(_Provider(ctx), InMemorySettingsStore())
    links, notes = await svc.build_links(7)
    assert len(links) == 1 and links[0].startswith("vmess://")
    payload = json.loads(base64.b64decode(links[0][8:]))
    assert payload["add"] == "127.0.0.1" and payload["port"] == "1"
    assert "test-user" in payload["ps"] and "منقضی" in payload["ps"]
    assert notes and "test-user" in notes[0]
    page = await svc.build_page(7)
    assert page.sections and "test-user" in page.sections[0].title


@pytest.mark.asyncio
async def test_limited_disabled_and_precedence():
    # service JSON (Rebecca spelling) overrides global; admin wins over both
    ctx = SubscriptionContext(
        user=_user(status="limited"), accounts=[],
        service_placeholder_settings=json.dumps(
            {"enabled": True, "limited_remark": "Service {USERNAME}"}),
        admin_placeholder_settings={"limited_remark": "Admin {USERNAME} {DATA_LEFT}"})
    svc = PortalService(_Provider(ctx), InMemorySettingsStore())
    links, _ = await svc.build_links(7)
    payload = json.loads(base64.b64decode(links[0][8:]))
    assert payload["ps"].startswith("Admin test-user")

    # disabled-by-policy: no placeholder (empty as before, operator's choice)
    ctx2 = SubscriptionContext(
        user=_user(status="disabled"), accounts=[],
        admin_placeholder_settings={"enabled": False})
    svc2 = PortalService(_Provider(ctx2), InMemorySettingsStore())
    links2, _ = await svc2.build_links(7)
    assert links2 == []

    # active user never sees a placeholder
    ctx3 = SubscriptionContext(user=_user(status="active"), accounts=[])
    svc3 = PortalService(_Provider(ctx3), InMemorySettingsStore())
    links3, _ = await svc3.build_links(7)
    assert links3 == []


def test_placeholder_settings_defaults_persian():
    s = PortalSettings().normalize()
    assert s.subscription_placeholder_enabled is True
    assert "{USERNAME}" in s.expired_remark
    assert PortalSettings(expired_remark="  ").normalize().expired_remark


@pytest.mark.asyncio
async def test_past_expiry_derived_live_before_status_flip():
    user = _user(status="active")
    user.expire_at = datetime.now(timezone.utc) - timedelta(days=1)
    ctx = SubscriptionContext(user=user, accounts=[])
    svc = PortalService(_Provider(ctx), InMemorySettingsStore())
    links, notes = await svc.build_links(7)
    assert len(links) == 1 and "منقضی" in notes[0]
