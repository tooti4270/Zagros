"""Bug hunt §4 M7 — host remark/path/address are ``str.format_map``
templates with no guard: one malformed host breaks subscription
generation for EVERY user on the inbound.

``process_inbounds_and_tags`` calls ``.format_map(format_variables)`` on
raw admin-authored strings. A remark/path containing a literal ``{``
(unclosed) raises ``ValueError``; a ``{x.y}`` placeholder raises
``AttributeError``. Either escapes the per-host loop and 500s every
subscription fetch (v2ray/clash/sing-box) for every user served by that
host, until someone guesses which host is at fault.

Pins: a malformed host renders with its raw string as fallback and the
remaining hosts/users still generate; well-formed templates keep
substituting exactly as before.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

import app.db  # noqa: E402,F401 — DB package first breaks the import cycle
from app.subscription import share  # noqa: E402


class _Settings:
    def model_dump(self):
        return {"id": "00000000-0000-0000-0000-000000000000"}


class _Conf:
    """Recording stand-in for the share-link configuration builders."""

    def __init__(self):
        self.added = []

    def add(self, remark, address, inbound, settings):
        self.added.append({"remark": remark, "address": address,
                           "inbound": inbound, "settings": settings})

    def render(self, reverse=False):
        return self.added


from app.models.proxy import ProxyTypes  # noqa: E402

_PROTOCOL = ProxyTypes.VLESS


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


def _run(monkeypatch, hosts):
    fake_xray = SimpleNamespace(
        config=SimpleNamespace(inbounds_by_tag={"tag1": _inbound()}),
        hosts={"tag1": hosts})
    monkeypatch.setattr(share, "xray", fake_xray)
    conf = _Conf()
    format_variables = share.setup_format_variables(
        {"username": "u1", "status": "active", "expire": None,
         "data_limit": None, "used_traffic": 0})
    result = share.process_inbounds_and_tags(
        inbounds={_PROTOCOL: ["tag1"]},
        proxies={_PROTOCOL: _Settings()},
        format_variables=format_variables,
        conf=conf, reverse=False)
    assert result is conf.added
    return conf.added


def test_wellformed_templates_still_substitute(monkeypatch):
    added = _run(monkeypatch, [_host()])
    assert len(added) == 1
    assert added[0]["remark"] == "Tehran u1"
    assert added[0]["inbound"]["path"] == "/ok-u1"
    assert added[0]["address"] == "203.0.113.7"


def test_unclosed_brace_in_remark_does_not_500(monkeypatch):
    added = _run(monkeypatch, [_host(remark="Tehran {")])
    assert len(added) == 1, "the malformed host must still produce a link"
    assert added[0]["remark"] == "Tehran {", "raw string is the fallback"


def test_unclosed_brace_in_path_does_not_500(monkeypatch):
    added = _run(monkeypatch, [_host(path="/cdn{")])
    assert len(added) == 1
    assert added[0]["inbound"]["path"] == "/cdn{"


def test_attribute_placeholder_in_address_does_not_500(monkeypatch):
    added = _run(monkeypatch, [_host(address=["{SERVER_IP.x}"])])
    assert len(added) == 1
    assert added[0]["address"] == "{SERVER_IP.x}"


def test_one_bad_host_does_not_break_the_others(monkeypatch):
    added = _run(monkeypatch, [
        _host(remark="bad {"),
        _host(remark="good {USERNAME}"),
    ])
    assert [a["remark"] for a in added] == ["bad {", "good u1"]
