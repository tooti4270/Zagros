"""Tests for the flush-and-hold gate (tail-usage loss on core restart).

Usage is collected on a 60 s sweep; a core whose counters live only in
the daemon loses the uncollected tail when it restarts/stops between
sweeps. The gate (app.platform.usage_recorder.destructive_core_op,
injected into CoreManager by PlatformRuntime) must bill that tail
first and hold the recorder pass lock across the operation — and must
stay completely inert while disabled (boot hydration / hostctl),
where a flush against unrestored trackers would double-count.

Runs on the real PlatformRuntime + Alembic schema, like
test_usage_recorder.py, with a volatile driver whose counters reset
on stop (the daemon-memory generation change).
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_NEED = ("sqlalchemy", "fastapi")
_HAS = all(importlib.util.find_spec(m) for m in _NEED)
pytestmark = pytest.mark.skipif(not _HAS, reason="full panel requirements not installed")


def _migrate(env: dict[str, str]) -> None:
    r = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"),
         "upgrade", "head"], cwd=ROOT, env=env,
        capture_output=True, text=True, timeout=300, check=False)
    assert r.returncode == 0, f"alembic upgrade failed:\n{r.stderr}"


if _HAS:
    from app.cores.base import BaseCoreDriver
    from app.cores.stats import DeltaTracker
    from app.cores.types import (
        Capability,
        CoreMetadata,
        CoreState,
        CoreStatus,
        HealthStatus,
        UsageRecord,
    )
    from app.platform import usage_recorder

    class VolatileDriver(BaseCoreDriver):
        """Cumulative counters held only in 'daemon memory': stop()
        destroys them, exactly like a real core process restart."""

        metadata = CoreMetadata(
            id="volatile-core", name="Volatile", protocols=["wireguard"],
            capabilities={Capability.USER_MANAGEMENT,
                          Capability.SUSPEND_RESUME,
                          Capability.USAGE_ACCOUNTING})

        def __init__(self, settings=None):
            super().__init__(settings)
            self._usage = DeltaTracker()
            self.counters: dict[str, tuple[int, int]] = {}
            self.events: list[str] = []
            self.running = True
            self.lock_held_during_stop: bool | None = None

        async def start(self):
            self.events.append("start")
            self.running = True

        async def stop(self):
            self.events.append("stop")
            # The recorder sweep uses a non-blocking acquire on this
            # lock; if the gate holds it across the stop, a sweep tick
            # landing here skips instead of reading a dying core.
            self.lock_held_during_stop = not usage_recorder._pass_lock.acquire(
                blocking=False)
            if not self.lock_held_during_stop:
                usage_recorder._pass_lock.release()
            self.counters.clear()  # daemon memory dies with the process
            self.running = False

        async def status(self):
            return CoreStatus(
                core_id=self.metadata.id,
                state=CoreState.RUNNING if self.running else CoreState.STOPPED,
                health=HealthStatus.HEALTHY, core_version="1.0")

        async def get_logs(self, tail=200):
            yield "volatile"

        async def create_account(self, account): pass
        async def update_account(self, account): pass

        async def delete_account(self, account_id):
            self.events.append("delete")
            self.counters.pop(account_id, None)

        async def build_client_config(self, account, node=None):
            return "wg://x"

        async def sync_accounts(self, accounts): pass

        async def get_usage(self, account_ids=None, since=None):
            self.events.append("usage")
            out = []
            for account_id, (up, down) in self.counters.items():
                if account_ids is not None and account_id not in account_ids:
                    continue
                du, dd = self._usage.observe(account_id, up, down)
                out.append(UsageRecord(
                    core_id=self.metadata.id, account_id=account_id,
                    uplink_bytes=du, downlink_bytes=dd))
            return out


@pytest.fixture()
def runtime(tmp_path, monkeypatch):
    db = tmp_path / "platform.db"
    env = os.environ.copy()
    env.update({
        "ZAGROS_DATABASE_URL": f"sqlite:///{db}",
        "SQLALCHEMY_DATABASE_URL": f"sqlite:///{db.parent / 'legacy.db'}",
        "ZAGROS_SECRET_KEY": "flush-gate-test-key-0123456789",
        "ZAGROS_ALEMBIC_INI": str(ROOT / "alembic.ini"),
    })
    for var in ("ZAGROS_DATABASE_URL", "SQLALCHEMY_DATABASE_URL",
                "ZAGROS_SECRET_KEY", "ZAGROS_ALEMBIC_INI"):
        monkeypatch.setenv(var, env[var])
    _migrate(env)

    from app.platform.runtime import PlatformRuntime

    rt = PlatformRuntime.from_env()
    rt.verify_schema()
    usage_recorder.set_flush_gate_enabled(False)
    yield rt
    usage_recorder.set_flush_gate_enabled(False)
    for var in ("ZAGROS_DATABASE_URL", "SQLALCHEMY_DATABASE_URL",
                "ZAGROS_SECRET_KEY", "ZAGROS_ALEMBIC_INI"):
        monkeypatch.delenv(var, raising=False)


def _mk(runtime, username="gate01", account_id="acct-1"):
    driver = VolatileDriver()
    runtime.core_manager.attach(
        "volatile-core", driver, enabled=True, state=CoreState.RUNNING)
    pid = runtime.users.upsert_user(username=username, status="active")
    runtime.users.upsert_core_account(
        user_id=pid, core_id="volatile-core", account_id=account_id,
        protocol="wireguard", enabled=True, settings={})
    return driver, pid


def _quota(runtime, pid) -> int:
    entry = asyncio.run(runtime.quota.get(pid))
    return entry.total_bytes if entry is not None else 0


def test_manager_restart_bills_tail_exactly_once(runtime):
    driver, pid = _mk(runtime)
    usage_recorder.set_flush_gate_enabled(True)

    # Traffic since the last sweep, never collected.
    driver.counters["acct-1"] = (1000, 2000)
    asyncio.run(runtime.core_manager.restart_core("volatile-core"))

    # Flush read the counters BEFORE stop destroyed them, and the
    # tail landed in quota exactly once.
    assert driver.events.index("usage") < driver.events.index("stop")
    assert driver.events.index("stop") < driver.events.index("start")
    assert _quota(runtime, pid) == 3000

    # Post-restart traffic bills only its own delta — no replay of
    # the pre-restart generation, no double-count of the tail.
    driver.counters["acct-1"] = (100, 100)
    assert asyncio.run(usage_recorder.record_once(runtime)) == 1
    assert _quota(runtime, pid) == 3200
    assert asyncio.run(usage_recorder.record_once(runtime)) == 0
    assert _quota(runtime, pid) == 3200


def test_gate_holds_pass_lock_across_stop(runtime):
    driver, pid = _mk(runtime)
    usage_recorder.set_flush_gate_enabled(True)
    driver.counters["acct-1"] = (10, 20)

    asyncio.run(runtime.core_manager.stop_core("volatile-core"))

    # During stop() the pass lock was held (a sweep tick would have
    # skipped), and it is free again afterwards.
    assert driver.lock_held_during_stop is True
    assert usage_recorder._pass_lock.acquire(blocking=False)
    usage_recorder._pass_lock.release()
    assert _quota(runtime, pid) == 30


def test_disabled_gate_never_flushes(runtime):
    """Boot hydration / hostctl: gate off = destructive ops proceed
    without touching counters (a flush there would emit whole
    cumulative counters against unrestored trackers)."""
    driver, pid = _mk(runtime)
    assert usage_recorder.flush_gate_enabled() is False

    driver.counters["acct-1"] = (1000, 2000)
    asyncio.run(runtime.core_manager.restart_core("volatile-core"))

    assert "usage" not in driver.events
    assert _quota(runtime, pid) == 0
    assert driver.lock_held_during_stop is False


def test_nested_gate_does_not_deadlock(runtime):
    driver, pid = _mk(runtime)
    usage_recorder.set_flush_gate_enabled(True)
    driver.counters["acct-1"] = (500, 500)

    async def nested():
        async with usage_recorder.destructive_core_op(runtime, "volatile-core"):
            # Nested async gate (manager op inside an outer gate) and
            # the sync twin on a worker thread (legacy xray stop
            # inside a manager gate) must both pass through.
            async with usage_recorder.destructive_core_op(
                    runtime, "volatile-core"):
                pass

            def sync_twin():
                with usage_recorder.destructive_core_op_sync(
                        runtime, "volatile-core"):
                    return usage_recorder.flush_gate_depth()

            assert await asyncio.to_thread(sync_twin) == 2
            await runtime.core_manager.restart_core("volatile-core")

    asyncio.run(asyncio.wait_for(nested(), timeout=30))
    # Outer gate flushed the tail once; the nested restart lost nothing.
    assert _quota(runtime, pid) == 1000


def test_account_delete_bills_tail_first(runtime):
    driver, pid = _mk(runtime)
    usage_recorder.set_flush_gate_enabled(True)
    driver.counters["acct-1"] = (700, 300)

    results = asyncio.run(
        runtime.core_manager.deprovision_user({"volatile-core": "acct-1"}))

    assert results[0].success is True
    assert driver.events.index("usage") < driver.events.index("delete")
    assert _quota(runtime, pid) == 1000


def test_scoped_flush_leaves_other_cores_alone(runtime):
    driver, pid = _mk(runtime)
    other = VolatileDriver()
    other.metadata = CoreMetadata(
        id="other-core", name="Other", protocols=["wireguard"],
        capabilities={Capability.USER_MANAGEMENT,
                      Capability.USAGE_ACCOUNTING})
    runtime.core_manager.attach(
        "other-core", other, enabled=True, state=CoreState.RUNNING)
    pid2 = runtime.users.upsert_user(username="gate02", status="active")
    runtime.users.upsert_core_account(
        user_id=pid2, core_id="other-core", account_id="acct-2",
        protocol="wireguard", enabled=True, settings={})
    usage_recorder.set_flush_gate_enabled(True)

    driver.counters["acct-1"] = (100, 100)
    other.counters["acct-2"] = (900, 900)
    asyncio.run(runtime.core_manager.restart_core("volatile-core"))

    # Only the destroyed core was read/billed; the other core's tail
    # stays for the regular sweep (no node/other-core round-trips).
    assert _quota(runtime, pid) == 200
    assert "usage" not in other.events
    assert _quota(runtime, pid2) == 0
    asyncio.run(usage_recorder.record_once(runtime))
    assert _quota(runtime, pid2) == 1800


def test_sync_gate_flushes_from_plain_thread(runtime):
    """Legacy xray path: sync gate on a non-loop thread flushes via
    the job loop and holds the lock across the body."""
    driver, pid = _mk(runtime)
    usage_recorder.set_flush_gate_enabled(True)
    driver.counters["acct-1"] = (250, 250)
    seen = {}

    def body():
        with usage_recorder.destructive_core_op_sync(runtime, "volatile-core"):
            seen["locked"] = not usage_recorder._pass_lock.acquire(
                blocking=False)
            if not seen["locked"]:
                usage_recorder._pass_lock.release()
            driver.counters.clear()  # the destructive op

    thread = threading.Thread(target=body)
    thread.start()
    thread.join(timeout=30)
    assert not thread.is_alive(), "sync gate deadlocked"
    assert seen["locked"] is True
    assert _quota(runtime, pid) == 500
