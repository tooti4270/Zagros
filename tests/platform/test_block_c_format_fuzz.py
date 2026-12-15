"""Block C — C-2 permanent fuzz gate for bug hunt §4 M7.

The Step 1 fix guarded ``app/subscription/share.py`` and the portal
HostSettingsEngine already had the same fail-safe. Block C found one
remaining unguarded ``format_map`` on the xray driver's host rendering
path: a malformed legacy host remark/address raised out of
``describe_delivery`` and the portal substituted an honest-failure note
for the user's ENTIRE xray delivery. This gate drives a hostile corpus
through every subscription rendering surface so the class cannot return.
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

import app.db  # noqa: E402,F401 — DB package first breaks the import cycle
from app.cores.delivery import (  # noqa: E402
    ArtifactKind,
    DeliveryArtifact,
    DeliveryProfile,
    DeliverySection,
)
from app.cores.drivers.xray.driver import XrayDriver  # noqa: E402
from app.models.proxy import ProxyTypes  # noqa: E402
from app.portal.hostengine import (  # noqa: E402
    HostEntry,
    HostSettingsEngine,
    render_host_remark,
    render_host_single,
    render_host_value,
)
from app.subscription import share  # noqa: E402

HOSTILE = [
    "{",
    "}",
    "{}",
    "{USERNAME",
    "prefix { suffix",
    "{x.y}",
    "{0}",
    "{SERVER_IP.x}",
    "{{",
    "}}",
    "{{USERNAME}",
    "{USERNAME}}",
    "{ USERNAME }",
    "{USERNAME!r}",
    "{USERNAME:>{width}}",
    "quote ' and \" and \\",
    "متن فارسی {نام} 🚀",
    "%s %(name)s",
    "{a{b}c}",
    "{}{USERNAME}",
]

VARIABLES = defaultdict(lambda: "<missing>", {
    "USERNAME": "alice",
    "SERVER_IP": "203.0.113.9",
    "PROTOCOL": "VLESS",
    "TRANSPORT": "tcp",
})


@pytest.mark.parametrize("value", HOSTILE)
def test_xray_driver_host_render_never_raises(value):
    out = XrayDriver._render_host_value(value, VARIABLES)
    assert isinstance(out, str)
    if value in ("{", "{x.y}", "{0}", "{SERVER_IP.x}",
                 "{a{b}c}", "{{USERNAME}"):
        assert out == value


def test_xray_driver_wellformed_template_still_substitutes():
    assert XrayDriver._render_host_value(
        "edge {USERNAME}", VARIABLES) == "edge alice"
    assert XrayDriver._render_host_value(
        "{USERNAME}@{SERVER_IP}", VARIABLES) == "alice@203.0.113.9"


@pytest.mark.parametrize("value", HOSTILE)
def test_hostengine_renderers_never_raise(value):
    for renderer in (render_host_value, render_host_single,
                     render_host_remark):
        out = renderer(value, VARIABLES)
        assert out is None or isinstance(out, str)


@pytest.mark.parametrize("value", HOSTILE)
def test_hostengine_expansion_survives_hostile_remark(value):
    profile = DeliveryProfile(core_id="fake", sections=[DeliverySection(
        protocol="vless", title="VLESS", engine="xray", inbound_tag="in-a",
        artifacts=[DeliveryArtifact(
            kind=ArtifactKind.LINK, label="base",
            content=("vless://11111111-2222-3333-4444-555555555555"
                     "@old.example.com:443?type=tcp&security=none#base"))])])
    out = HostSettingsEngine().expand(
        profile, {"in-a": [HostEntry(remark=value,
                                     address="new.example.com")]},
        VARIABLES)
    links = [a for s in out.sections for a in s.artifacts
             if a.kind is ArtifactKind.LINK]
    assert links, "hostile host remark must not kill the delivery"
    assert all("new.example.com" in a.content for a in links)


class _Settings:
    def model_dump(self):
        return {"id": "00000000-0000-0000-0000-000000000000"}


class _Conf:
    def __init__(self):
        self.added = []

    def add(self, remark, address, inbound, settings):
        self.added.append({"remark": remark, "address": address,
                           "inbound": inbound, "settings": settings})

    def render(self, reverse=False):
        return self.added


def _inbound():
    return {"network": "tcp", "sni": [], "host": [], "port": 443,
            "tls": "tls", "path": "/ok-{USERNAME}", "fp": "",
            "allowinsecure": ""}


def _host(**overrides):
    host = {"sni": [], "host": [], "address": ["203.0.113.7"], "path": None,
            "port": None, "tls": None, "alpn": [], "fingerprint": "",
            "allowinsecure": "", "mux_enable": False,
            "fragment_setting": None, "noise_setting": None,
            "random_user_agent": "", "use_sni_as_host": False,
            "remark": "Tehran {USERNAME}"}
    host.update(overrides)
    return host


@pytest.mark.parametrize("value", HOSTILE)
def test_legacy_share_renderer_never_raises(monkeypatch, value):
    fake_xray = SimpleNamespace(
        config=SimpleNamespace(inbounds_by_tag={"tag1": _inbound()}),
        hosts={"tag1": [_host(remark=value, address=[value],
                              path=value)]})
    monkeypatch.setattr(share, "xray", fake_xray)
    conf = _Conf()
    format_variables = share.setup_format_variables(
        {"username": "u1", "status": "active", "expire": None,
         "data_limit": None, "used_traffic": 0})
    result = share.process_inbounds_and_tags(
        inbounds={ProxyTypes.VLESS: ["tag1"]},
        proxies={ProxyTypes.VLESS: _Settings()},
        format_variables=format_variables,
        conf=conf, reverse=False)
    assert result is conf.added
    assert len(conf.added) == 1
