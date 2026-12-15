"""Bug hunt §3 H4: legacy Xray core stop() terminated the process but
never waited — restart() immediately spawned a new Xray binding the
same ports while the old one might still be shutting down (or ignoring
SIGTERM), and the dropped Popen handle was never reaped.
"""
import subprocess
import sys
import time

from app.xray.core import XRayCore


def _core_with_process(argv):
    core = XRayCore.__new__(XRayCore)
    core.process = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
    core.restarting = False
    core.bandwidth_user_ids = set()
    core._on_stop_funcs = []
    return core


def test_stop_waits_for_a_cooperative_process():
    core = _core_with_process([sys.executable, "-c", "import time; time.sleep(60)"])
    proc = core.process
    core.stop()
    assert proc.poll() is not None, "stop() returned while the process still lived"
    assert core.process is None


def test_stop_escalates_to_kill_when_sigterm_is_ignored():
    stubborn = (
        "import signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "time.sleep(60)\n"
    )
    core = _core_with_process([sys.executable, "-c", stubborn])
    proc = core.process
    time.sleep(0.3)  # let the handler install
    start = time.monotonic()
    core.stop()
    elapsed = time.monotonic() - start
    assert proc.poll() is not None, "a SIGTERM-ignoring process survived stop()"
    assert elapsed < 20, "stop() hung instead of escalating to SIGKILL"
