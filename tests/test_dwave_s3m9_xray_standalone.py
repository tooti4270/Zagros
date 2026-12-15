"""Bug hunt §3 M9: standalone Xray (node) had no orphan adoption and
a TOCTOU API port. The backend only knew its own Popen handle: after
an agent restart the previous Xray (start_new_session) kept serving
the old config while the new backend reported the core down, and the
API port was chosen by bind-close-reuse, so another process could
grab it before Xray started. The backend now persists a pidfile,
verifies + sweeps a previous life before start, reports an adopted
orphan as running, and retries with a fresh API port on bind failure.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.cores.drivers.xray.standalone import StandaloneXrayBackend  # noqa: E402

FAKE_XRAY = """#!/usr/bin/env python3
import json, socket, sys, time
if len(sys.argv) >= 2 and sys.argv[1] == "version":
    print("Xray 1.8.0 (fake)")
    raise SystemExit(0)
cfg = json.load(open(sys.argv[3]))
api = next(i for i in cfg["inbounds"] if i["tag"] == "API_INBOUND")
sock = socket.socket()
try:
    sock.bind(("127.0.0.1", api["port"]))
except OSError:
    print("failed to start API inbound: bind: address already in use", flush=True)
    raise SystemExit(1)
sock.listen(1)
while True:
    time.sleep(60)
"""


def _backend(tmp_path) -> StandaloneXrayBackend:
    binary = tmp_path / "xray"
    binary.write_text(FAKE_XRAY, encoding="utf-8")
    os.chmod(binary, 0o755)
    settings = {
        "executable_path": str(binary),
        "assets_path": str(tmp_path / "assets"),
        "config_path": str(tmp_path / "xray.json"),
    }
    backend = StandaloneXrayBackend(settings)
    backend.apply_config_document({
        "inbounds": [{"tag": "vless-42005", "port": 42005,
                      "protocol": "vless", "settings": {"clients": []}}],
        "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}],
    })
    return backend


def test_orphan_from_previous_life_is_seen_and_swept(tmp_path):
    first = _backend(tmp_path)
    first.start()
    orphan_pid = first._process.pid
    assert first.is_running()

    # agent restart: a brand-new backend over the same data dir. The
    # document sync inside _backend() sees the core "running" (the
    # verified orphan) and restarts it onto the fresh document — the
    # orphan is swept and the new backend owns the live process.
    second = _backend(tmp_path)
    try:
        assert second.is_running(), "verified orphan must read as running"
        assert second._process is not None and second._process.pid != orphan_pid
        deadline = time.time() + 5
        while time.time() < deadline and Path(f"/proc/{orphan_pid}").exists():
            first._process.poll()  # reap the zombie (this process owns it)
            time.sleep(0.05)
        assert not Path(f"/proc/{orphan_pid}").exists(), "orphan was not swept"
    finally:
        second.stop()
    assert not second.is_running()


def test_api_port_grabbed_after_selection_retries_with_fresh_port(tmp_path):
    backend = _backend(tmp_path)
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", backend._api_port))
    blocker.listen(1)
    try:
        backend.start()
    finally:
        blocker.close()
    try:
        assert backend.is_running()
        assert backend._api_port != 0
    finally:
        backend.stop()
