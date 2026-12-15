"""Telegram WEB host expansion: tg://webproxy links are portless by
protocol (fixed 443). The authority-link expander used to drop them
("needs an address and a port") and would have rewritten them to the
tg://proxy form — both break delivery."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_NEED = ("pydantic",)
_HAS = all(importlib.util.find_spec(m) for m in _NEED)
pytestmark = pytest.mark.skipif(not _HAS, reason="panel requirements not installed")

WEB = "tg://webproxy?server=proxy.example.com&secret=dd0123456789abcdef0123456789abcdef"
PROXY = "tg://proxy?server=203.0.113.7&port=8585&secret=0123456789abcdef0123456789abcdef"


def _engine():
    from app.portal.hostengine import HostSettingsEngine

    return HostSettingsEngine()


def _entry(**kw):
    from app.portal.hostengine import HostEntry

    return HostEntry(**{"remark": "🛸 Zagros ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]",
                        "address": "{SERVER_IP}", **kw})


def _artifact(content: str):
    from app.cores.delivery import ArtifactKind, DeliveryArtifact

    return DeliveryArtifact(kind=ArtifactKind.LINK, label="Telegram WEB",
                            content=content)


def test_webproxy_link_survives_default_host():
    notes: list[str] = []
    out = _engine()._expand_authority_link(
        _artifact(WEB), [_entry()], {"USERNAME": "alice"}, notes)
    assert len(out) == 1
    assert out[0].content == WEB
    assert notes == []


def test_webproxy_address_override_and_port_ignored():
    notes: list[str] = []
    out = _engine()._expand_authority_link(
        _artifact(WEB),
        [_entry(address="backup.example.com", port=8443)],
        {"USERNAME": "alice"}, notes)
    assert len(out) == 1
    assert out[0].content.startswith(
        "tg://webproxy?server=backup.example.com&secret=dd")
    assert "port=" not in out[0].content
    assert any("443" in n for n in notes)


def test_mtproto_proxy_link_unchanged():
    notes: list[str] = []
    out = _engine()._expand_authority_link(
        _artifact(PROXY), [_entry()], {"USERNAME": "alice"}, notes)
    assert len(out) == 1
    assert out[0].content == PROXY
