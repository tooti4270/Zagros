"""Node-side listener overrides must never be silently reverted by sync.

Regression: OpenVPN bound to node-IP:53 on the node (master document
said 53054/0.0.0.0) was silently reverted by the next full sync. The
sync now preserves node-side port/listen edits in the pushed document
and reports them; ordinary convergence (master moved, node still at
the last-pushed baseline) still follows the master.
"""
from __future__ import annotations

import copy
import sys
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.nodes.service import (  # noqa: E402
    _document_listeners,
    _preserve_node_overrides,
    _settings_listeners,
)

MASTER_DOC = {"inbounds": [
    {"tag": "openvpn53", "protocol": "openvpn", "port": 53054,
     "listen": "0.0.0.0"},
    {"tag": "openvpn", "protocol": "openvpn", "port": 1194,
     "listen": "0.0.0.0"},
]}


def test_listener_maps():
    assert _document_listeners(MASTER_DOC)["openvpn53"] == {
        "port": 53054, "listen": "0.0.0.0"}
    settings = {"listeners": [{"tag": "openvpn53", "port": 53,
                               "listen": "203.0.113.7"}]}
    assert _settings_listeners(settings)["openvpn53"] == {
        "port": 53, "listen": "203.0.113.7"}
    assert _settings_listeners({}) == {}
    assert _document_listeners({}) == {}


def test_node_override_preserved_and_reported():
    document = copy.deepcopy(MASTER_DOC)
    node = {"openvpn53": {"port": 53, "listen": "203.0.113.7"},
            "openvpn": {"port": 1194, "listen": "0.0.0.0"}}
    baseline = {"openvpn53": {"port": 53054, "listen": "0.0.0.0"},
                "openvpn": {"port": 1194, "listen": "0.0.0.0"}}
    preserved = _preserve_node_overrides(
        "openvpn", document, node, baseline)
    assert len(preserved) == 1
    assert preserved[0]["tag"] == "openvpn53"
    assert preserved[0]["node"]["port"] == 53
    assert preserved[0]["master"]["port"] == 53054
    entry = document["inbounds"][0]
    assert entry["port"] == 53
    assert entry["listen"] == "203.0.113.7"
    # untouched listener stays master-shaped
    assert document["inbounds"][1]["port"] == 1194


def test_convergence_follows_master():
    # master moved 1194 -> 1195; node still serves the baseline 1194:
    # that is convergence, not a node-side edit — master wins silently
    document = {"inbounds": [{"tag": "openvpn", "port": 1195,
                              "listen": "0.0.0.0"}]}
    node = {"openvpn": {"port": 1194, "listen": "0.0.0.0"}}
    baseline = {"openvpn": {"port": 1194, "listen": "0.0.0.0"}}
    preserved = _preserve_node_overrides(
        "openvpn", document, node, baseline)
    assert preserved == []
    assert document["inbounds"][0]["port"] == 1195


def test_no_baseline_still_preserves_working_listener():
    document = copy.deepcopy(MASTER_DOC)
    node = {"openvpn53": {"port": 53, "listen": None}}
    preserved = _preserve_node_overrides("openvpn", document, node, {})
    assert len(preserved) == 1
    assert document["inbounds"][0]["port"] == 53
    # listen untouched when the node does not report one
    assert document["inbounds"][0]["listen"] == "0.0.0.0"


def test_matching_node_is_noop():
    document = copy.deepcopy(MASTER_DOC)
    node = _document_listeners(MASTER_DOC)
    assert _preserve_node_overrides(
        "openvpn", document, node, node) == []
    assert document == MASTER_DOC
