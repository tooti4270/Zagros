"""Bug hunt §3 M2–M4: OpenVPN management ports, server.conf field
validation, and disconnect-hook JSON encoding.

M2: duplicate/reserved management ports were accepted despite the
allocator claiming they could never collide.
M3: cipher, fallback cipher, auth digest, DNS and listen values were
interpolated into server.conf without an allowlist/IP validation, so
quotes or CR/LF could inject arbitrary directives.
M4: the shell disconnect hook interpolated common_name directly into
JSON, losing (or corrupting) final usage for quote/backslash names.
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.openvpn.backend import LocalOpenVPNBackend  # noqa: E402
from app.cores.drivers.openvpn.driver import OpenVPNDriver  # noqa: E402


class FakeBackend:
    def version(self):
        return "2.6.0"

    def disconnect_log_path(self, tag: str) -> str:
        return f"/tmp/ovpn-{tag}/disconnect-log.jsonl"

    def is_running(self):
        return False

    def configure(self, specs):
        self.specs = specs

    def set_auth_handler(self, handler):
        self.auth_handler = handler

    def restart(self):
        raise AssertionError("invalid documents must not be published")


def _driver(settings=None):
    return OpenVPNDriver(settings=settings or {}, backend=FakeBackend())


def _two_listeners(**overrides):
    listeners = [
        {"tag": "a", "port": 1194, "proto": "udp", "subnet": "10.8.0.0"},
        {"tag": "b", "port": 1195, "proto": "udp", "subnet": "10.9.0.0"},
    ]
    for key, values in overrides.items():
        for listener, value in zip(listeners, values):
            if value is not None:
                listener[key] = value
    return {"management_port": 17505, "listeners": listeners}


def test_m2_duplicate_explicit_management_ports_are_rejected():
    driver = _driver(_two_listeners(management_port=(17600, 17600)))
    with pytest.raises(CoreError, match="management port"):
        driver._listener_mgmt_ports()


def test_m2_explicit_management_port_cannot_equal_derived_port():
    driver = _driver(_two_listeners(management_port=(17507, None)))
    with pytest.raises(CoreError, match="management port"):
        driver._listener_mgmt_ports()


def test_m2_management_port_cannot_shadow_a_listener_port():
    driver = _driver(_two_listeners(management_port=(1194, None)))
    with pytest.raises(CoreError, match="management port"):
        driver._listener_mgmt_ports()


@pytest.mark.parametrize("field,value", [
    ("cipher", "AES-256-GCM\nup /tmp/pwn"),
    ("cipher_fallback", "AES-128-GCM\nscript-security 2"),
    ("auth", "SHA256\nup /tmp/pwn"),
    ("dns", '1.1.1.1"\nup /tmp/pwn'),
    ("listen", "127.0.0.1\nup /tmp/pwn"),
])
def test_m3_studio_document_rejects_directive_injection(field, value):
    driver = _driver()
    inbound = {"tag": "bad", "protocol": "ovpn", "port": 1194, field: value}
    with pytest.raises(CoreError):
        asyncio.run(driver.apply_studio_document({"inbounds": [inbound]}))


def test_m3_render_server_conf_validates_fields_directly():
    driver = _driver()
    listener = dict(driver._listeners()[0])
    listener["dns_servers"] = ["1.1.1.1 is not an IP"]
    with pytest.raises(CoreError, match="DNS"):
        driver.render_server_conf(
            listener, hook_path="/tmp/hook.sh", mgmt_port=17506,
            log_path="/tmp/disconnect-log.jsonl")

    listener = dict(driver._listeners()[0])
    listener["cipher"] = "AES-256-GCM:EVIL"
    with pytest.raises(CoreError, match="cipher"):
        driver.render_server_conf(
            listener, hook_path="/tmp/hook.sh", mgmt_port=17506,
            log_path="/tmp/disconnect-log.jsonl")


def test_m4_hook_round_trips_quote_and_backslash_common_names(tmp_path):
    driver = _driver()
    log_path = tmp_path / "disconnect-log.jsonl"
    hook_path = tmp_path / "client-disconnect.sh"
    hook_path.write_text(driver._render_hook(str(log_path)), encoding="utf-8")
    common_name = '1.al"ice\\,{"cn":"spoof"'
    env = {
        **os.environ,
        "common_name": common_name,
        "bytes_received": "1234",
        "bytes_sent": "5678",
        "time_duration": "90",
    }
    subprocess.run(["sh", str(hook_path)], env=env, check=True)

    records = LocalOpenVPNBackend._read_one_log(str(log_path))
    assert len(records) == 1
    assert records[0].common_name == common_name
    assert records[0].bytes_received == 1234
    assert records[0].bytes_sent == 5678
    assert records[0].duration_seconds == 90
