"""Bug hunt §3 M1: ManagedProcess.stop() killed the main PID but
never wait()ed after kill() (zombies) and never signalled the process
GROUP (daemon helpers/grandchildren survived holding their ports,
racing the next start()). Children are now spawned in their own
session and stop() group-signals + reaps.
"""
import os
import subprocess
import sys
import time

from app.cores.process import ManagedProcess

CHILD = (
    "import subprocess, sys, time;"
    "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']);"
    "print(gc.pid, flush=True);"
    "import signal;"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN);"
    "time.sleep(60)"
)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a zombie is not alive for our purposes — check its state
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[-1].split()[1:2] != [b"Z"]
    except OSError:
        return False


def test_stop_kills_grandchildren_and_reaps():
    proc = ManagedProcess([sys.executable, "-c", CHILD], stop_timeout=0.5)
    proc.start()
    main_pid = proc.pid
    assert main_pid
    # the child prints its grandchild's pid on the log stream
    deadline = time.time() + 10
    grandchild_pid = None
    while time.time() < deadline:
        for line in proc.logs():
            if line.strip().isdigit():
                grandchild_pid = int(line.strip())
                break
        if grandchild_pid:
            break
        time.sleep(0.05)
    assert grandchild_pid, "grandchild never reported its pid"
    assert _alive(grandchild_pid)

    proc.stop()

    assert not _alive(grandchild_pid), "grandchild survived stop() (no group kill)"
    # the main child was reaped, not left as a zombie for someone else
    with __import__("pytest").raises(ChildProcessError):
        os.waitpid(main_pid, os.WNOHANG)
