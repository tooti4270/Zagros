"""Rebecca item 2 — fresh-install completeness.

The default service must deliver every installed core: advertise_host
filled from the server IP, a default inbound created for cores that have
none (sing-box/SoftEther), and one inbound per core bound into the
default service — once per core, never overriding operator deletions.
Plus the delivery-context plumbing that made MTProto/Mieru/TrustTunnel
render "temporarily unavailable" on a blank advertise_host.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine

from app.persistence.base import create_schema
from app.platform import fresh_install
from app.platform.fresh_install import reconcile_fresh_install
from app.platform.runtime import PlatformRuntime


class _FakeDriver:
    """Duck-typed studio core: records applied documents, serves nothing."""

    def __init__(self, core_id, settings=None, default_inbounds=None):
        self.settings = {"advertise_host": "", **(settings or {})}
        self.metadata = SimpleNamespace(
            id=core_id, name=core_id, config_schema={},
            studio_inbounds_path="/inbounds", studio_max_inbounds=None,
            stop_when_no_inbounds=False,
            default_settings={"inbounds": default_inbounds or []})
        self.applied = []

    async def apply_studio_document(self, document):
        self.applied.append(document)

    async def listener_claims(self):
        return []

    async def status(self):
        from app.cores.types import CoreState

        return SimpleNamespace(state=CoreState.INSTALLED)


def _runtime(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path}/zagros.db"
    create_schema(create_engine(url))
    runtime = PlatformRuntime(
        database_url=url, master_secret="fresh-install-test-secret-0123")
    monkeypatch.setattr(fresh_install, "_refresh_members",
                        lambda service_id: None)
    return runtime


def _attach(runtime, core_id, driver, enabled=True):
    from app.cores.types import CoreState

    runtime.core_manager.attach(
        core_id, driver, enabled=enabled, state=CoreState.INSTALLED)


def test_singbox_default_inbound_created_and_bound(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path, monkeypatch)
    driver = _FakeDriver("sing-box", {"ports": {"vless": 10001}})
    _attach(runtime, "sing-box", driver)

    report = asyncio.run(reconcile_fresh_install(
        runtime, only_core="sing-box", public_ip="203.0.113.7"))

    assert report["warnings"] == []
    assert driver.settings["advertise_host"] == "203.0.113.7"
    assert driver.applied and driver.applied[-1]["inbounds"][0]["tag"] \
        == "sing-box-vless"
    from app.platform import services as svc

    service = svc.find_service_by_name(runtime.session_factory, "default")
    assert service is not None
    members = svc.service_rhosts(runtime.session_factory, service["id"])
    assert [(m["rhost"]["core_id"], m["rhost"]["inbound_tag"])
            for m in members] == [("sing-box", "sing-box-vless")]

    # Idempotent: a second reconcile creates/binds nothing new.
    report2 = asyncio.run(reconcile_fresh_install(
        runtime, only_core="sing-box", public_ip="203.0.113.7"))
    assert report2["warnings"] == []
    assert len(driver.applied) == 1
    members2 = svc.service_rhosts(runtime.session_factory, service["id"])
    assert len(members2) == 1


def test_operator_unbind_is_never_overridden(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path, monkeypatch)
    driver = _FakeDriver("sing-box", {"ports": {"vless": 10001}})
    _attach(runtime, "sing-box", driver)
    asyncio.run(reconcile_fresh_install(
        runtime, only_core="sing-box", public_ip="203.0.113.7"))

    from app.platform import services as svc

    service = svc.find_service_by_name(runtime.session_factory, "default")
    svc.replace_service_hosts(runtime.session_factory, service["id"], [])

    report = asyncio.run(reconcile_fresh_install(
        runtime, only_core="sing-box", public_ip="203.0.113.7"))
    assert svc.service_rhosts(runtime.session_factory, service["id"]) == []
    assert "left alone" in report["cores"]["sing-box"]["service"]


def test_no_public_ip_warns_and_does_not_fill_loopback(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path, monkeypatch)
    driver = _FakeDriver("mieru", {}, default_inbounds=[
        {"tag": "mieru-12012", "protocol": "mieru", "listen": "0.0.0.0",
         "port": 12012, "transport": "tcp", "security": "none"}])
    _attach(runtime, "mieru", driver)

    report = asyncio.run(reconcile_fresh_install(
        runtime, only_core="mieru", public_ip=""))

    assert driver.settings["advertise_host"] == ""
    assert any("advertise_host" in w for w in report["warnings"])
    # The inbound + binding still converge; only the dial address warns.
    assert "bound mieru-12012" in report["cores"]["mieru"]["service"]


def test_core_without_default_shape_warns_clearly(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path, monkeypatch)
    driver = _FakeDriver("mystery-core")
    _attach(runtime, "mystery-core", driver)

    report = asyncio.run(reconcile_fresh_install(
        runtime, only_core="mystery-core", public_ip="203.0.113.7"))

    assert any("no default inbound shape" in w for w in report["warnings"])
    assert report["cores"]["mystery-core"]["inbound"] \
        == "missing — no default shape"


def test_existing_services_without_default_are_left_alone(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path, monkeypatch)
    from app.platform import services as svc

    svc.create_service(runtime.session_factory, name="gold",
                       description=None, usage_coefficient=1.0)
    driver = _FakeDriver("sing-box", {"ports": {"vless": 10001}})
    _attach(runtime, "sing-box", driver)

    report = asyncio.run(reconcile_fresh_install(
        runtime, only_core="sing-box", public_ip="203.0.113.7"))

    assert svc.find_service_by_name(runtime.session_factory, "default") is None
    assert any("leaving service composition" in w
               for w in report["warnings"])


# --------------------------------------------------------------------- #
# delivery context: blank advertise_host + subscription host = working link
# --------------------------------------------------------------------- #

def _account(protocol, settings=None):
    from app.cores.types import UserAccount

    return UserAccount(user_id=1, username="u1", account_id="u1",
                       protocol=protocol, enabled=True,
                       settings=settings or {})


def test_mtproto_delivery_uses_context_host_and_emits_tg_link():
    from app.cores.delivery import ArtifactKind, DeliveryContext
    from app.cores.drivers.mtproto.driver import MTProtoProxyDriver

    driver = MTProtoProxyDriver({"work_dir": "/tmp", "advertise_host": ""},
                           backend=SimpleNamespace())
    profile = asyncio.run(driver.describe_delivery(
        _account("mtproto", {"inbound_tags": ["mtproto-8585"]}),
        DeliveryContext(public_host="203.0.113.7")))
    section = profile.sections[0]
    assert section.inbound_tag == "mtproto-8585"
    links = [a.content for a in section.artifacts
             if a.kind is ArtifactKind.LINK]
    assert links and links[0].startswith(
        "tg://proxy?server=203.0.113.7&port=8585&secret=")


def test_mieru_delivery_uses_context_host():
    from app.cores.delivery import ArtifactKind, DeliveryContext
    from app.cores.drivers.mieru.driver import MieruDriver

    driver = MieruDriver({"work_dir": "/tmp", "advertise_host": ""},
                         backend=SimpleNamespace())
    profile = asyncio.run(driver.describe_delivery(
        _account("mieru", {"password": "pw",
                           "inbound_tags": ["mieru-12012"]}),
        DeliveryContext(public_host="203.0.113.7")))
    links = [a.content for s in profile.sections for a in s.artifacts
             if a.kind is ArtifactKind.LINK]
    assert links and "@203.0.113.7?port=12012" in links[0]


def test_hostengine_rewrites_dial_links_without_notes():
    from app.cores.delivery import (
        ArtifactKind, DeliveryArtifact, DeliveryProfile, DeliverySection)
    from app.portal.hostengine import HostEntry, HostSettingsEngine

    engine = HostSettingsEngine()
    entry = HostEntry(
        remark="Zagros ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]",
        address="{SERVER_IP}")
    cases = [
        ("tg://proxy?server=203.0.113.7&port=8585&secret=abc",
         "tg://proxy?server=203.0.113.7&port=8585&secret=abc"),
        ("mierus://u1:pw@203.0.113.7?port=12012&protocol=TCP&profile=default#mieru-12012",
         "mierus://u1:pw@203.0.113.7?port=12012&protocol=TCP&profile=default"),
        ("ssh://u1:pw@203.0.113.7:2022#ssh",
         "ssh://u1:pw@203.0.113.7:2022"),
        ("tt://?opaque-tlv", "tt://?opaque-tlv"),
    ]
    for link, prefix in cases:
        profile = DeliveryProfile(core_id="x", sections=[DeliverySection(
            protocol="x", title="X", engine="x", inbound_tag="t1",
            artifacts=[DeliveryArtifact(
                kind=ArtifactKind.LINK, label="X", content=link, qr=True)])])
        out = engine.expand(profile, {"t1": [entry]}, {"USERNAME": "u1"})
        artifacts = out.sections[0].artifacts
        assert [a.kind for a in artifacts] == [ArtifactKind.LINK], link
        assert artifacts[0].content.startswith(prefix), artifacts[0].content


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
