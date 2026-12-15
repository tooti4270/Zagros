"""Bug hunt §3 M6: PPTP is_running() trusted any live PID in the
pidfile. A recycled PID belonging to an unrelated process read as
"ACCEL-PPP is running" (start refused, stop tore down state for a
daemon that was not there). The pidfile PID must be verified as the
configured accel-ppp executable via /proc/<pid>/exe (the SoftEther
backend's server_running pattern).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.cores.drivers.pptp.backend import LocalPptpBackend  # noqa: E402


def _backend(tmp_path, executable):
    return LocalPptpBackend({
        "work_dir": str(tmp_path),
        "executable_path": str(executable),
        "module_dir": str(tmp_path / "modules"),
        "management_port": 22001,
    })


def test_recycled_pid_of_unrelated_process_is_not_running(tmp_path):
    # the configured daemon binary is a file that is NOT the exe of
    # the process whose pid lands in the pidfile (this test process)
    backend = _backend(tmp_path, tmp_path / "accel-pppd")
    Path(backend.pid_path).write_text(str(os.getpid()), encoding="ascii")
    assert backend.is_running() is False


def test_pid_of_the_configured_executable_is_running(tmp_path):
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        backend = _backend(tmp_path, sys.executable)
        Path(backend.pid_path).write_text(str(child.pid), encoding="ascii")
        assert backend.is_running() is True
    finally:
        child.kill()
        child.wait()


def test_dead_pid_is_not_running(tmp_path):
    backend = _backend(tmp_path, sys.executable)
    Path(backend.pid_path).write_text("999999", encoding="ascii")
    assert backend.is_running() is False
