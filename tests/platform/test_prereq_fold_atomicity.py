"""Bug hunt §2 H1 + H2 — the usage fold must be exactly-once under failure.

H1: driver trackers advance their in-memory baseline at READ time, but
``record_once`` folded all cores in one unguarded sequence (journal
append, then a per-user ``quota.add`` loop) and persisted baselines only
at the very end. A mid-fold failure therefore (a) lost the already-read
bytes for the rest of the process lifetime — the trackers had moved on —
and (b) double-counted the already-credited users after a restart, when
``restore_baselines`` handed back the stale persisted cursor.

H2: node usage deltas are consumed destructively at collect time (the
agent's cursor advances on read). The node fold caught its own failures
and discarded the batch — the agent never re-reports those bytes, so any
flaky tick permanently under-billed every node user.

Contract pinned here: a failed fold unit loses nothing and double-counts
nothing — after the failure clears, the next pass bills every byte
exactly once, in-process and across a restart; node deltas are held in a
durable panel-side buffer and acknowledged only once folded.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import subprocess
import sys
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

    class CumulativeDriver(BaseCoreDriver):
        """Cumulative-counter core double (same shape as the recorder
        tests'): instance state simulates process restarts."""

        metadata = CoreMetadata(
            id="prereq-cum", name="Cumulative", protocols=["wireguard"],
            capabilities={Capability.USER_MANAGEMENT, Capability.USAGE_ACCOUNTING})

        backend_counters: dict[str, tuple[int, int]] = {}

        def __init__(self, settings=None):
            super().__init__(settings)
            self._usage = DeltaTracker()

        async def start(self): pass
        async def stop(self): pass

        async def status(self):
            return CoreStatus(core_id=self.metadata.id, state=CoreState.RUNNING,
                              health=HealthStatus.HEALTHY, core_version="1.0")

        async def get_logs(self, tail=200):
            yield "cum"

        async def create_account(self, account): pass
        async def update_account(self, account): pass
        async def delete_account(self, account_id): pass
        async def build_client_config(self, account, node=None): return "wg://x"
        async def sync_accounts(self, accounts): pass

        async def get_usage(self, account_ids=None, since=None):
            out = []
            for account_id, (up, down) in self.backend_counters.items():
                if account_ids is not None and account_id not in account_ids:
                    continue
                du, dd = self._usage.observe(account_id, up, down)
                out.append(UsageRecord(core_id=self.metadata.id,
                                       account_id=account_id,
                                       uplink_bytes=du, downlink_bytes=dd))
            return out


@pytest.fixture()
def runtime(tmp_path, monkeypatch):
    db = tmp_path / "platform.db"
    env = os.environ.copy()
    env.update({
        "ZAGROS_DATABASE_URL": f"sqlite:///{db}",
        "SQLALCHEMY_DATABASE_URL": f"sqlite:///{db.parent / 'legacy.db'}",
        "ZAGROS_SECRET_KEY": "prereq-fold-test-key-0123456789",
        "ZAGROS_ALEMBIC_INI": str(ROOT / "alembic.ini"),
    })
    for var in env:
        if var.startswith(("ZAGROS_", "SQLALCHEMY_")):
            monkeypatch.setenv(var, env[var])
    _migrate(env)

    from app.platform.runtime import PlatformRuntime

    rt = PlatformRuntime.from_env()
    rt.verify_schema()
    CumulativeDriver.backend_counters.clear()
    yield rt
    for var in ("ZAGROS_DATABASE_URL", "SQLALCHEMY_DATABASE_URL",
                "ZAGROS_SECRET_KEY", "ZAGROS_ALEMBIC_INI"):
        monkeypatch.delenv(var, raising=False)


def _mk_account(runtime, username, core_id="prereq-cum", account_id="acct-1"):
    pid = runtime.users.upsert_user(username=username, status="active")
    runtime.users.upsert_core_account(
        user_id=pid, core_id=core_id, account_id=account_id,
        protocol="wireguard", enabled=True, settings={})
    return pid


def _total(runtime, pid) -> int:
    entry = asyncio.run(runtime.quota.get(pid))
    return 0 if entry is None else entry.total_bytes


def _run_pass(runtime):
    from app.platform import usage_recorder
    try:
        return asyncio.run(usage_recorder.record_once(runtime))
    except RuntimeError:
        return -1  # pre-fix record_once propagates fold failures


# --------------------------------------------------------------------- #
# H1 — local-core fold atomicity
# --------------------------------------------------------------------- #

def test_journal_failure_loses_nothing_and_never_double_counts(
        runtime, monkeypatch):
    from app.platform import usage_recorder  # noqa: F401

    driver = CumulativeDriver()
    runtime.core_manager.attach("prereq-cum", driver, enabled=True)
    pid = _mk_account(runtime, "fold-journal")
    CumulativeDriver.backend_counters["acct-1"] = (1000, 2000)

    async def boom(*args, **kwargs):
        raise RuntimeError("injected journal failure")

    monkeypatch.setattr(runtime.usage_journal, "append", boom)
    _run_pass(runtime)
    assert _total(runtime, pid) == 0
    snap = asyncio.run(runtime.baselines.get_many(["prereq-cum:acct-1"]))
    assert snap == {}, "baselines advanced for a fold that never landed"

    monkeypatch.undo()
    applied = _run_pass(runtime)
    assert applied == 1
    assert _total(runtime, pid) == 3000, "bytes lost by the failed fold"
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals["prereq-cum"] == (1000, 2000)

    _run_pass(runtime)
    assert _total(runtime, pid) == 3000, "bytes double-counted on repass"


def test_quota_failure_mid_fold_bills_each_user_exactly_once(
        runtime, monkeypatch):
    driver = CumulativeDriver()
    runtime.core_manager.attach("prereq-cum", driver, enabled=True)
    pid1 = _mk_account(runtime, "fold-u1", account_id="acct-1")
    pid2 = _mk_account(runtime, "fold-u2", account_id="acct-2")
    CumulativeDriver.backend_counters["acct-1"] = (100, 200)
    CumulativeDriver.backend_counters["acct-2"] = (300, 400)

    orig_add = runtime.quota.add
    failing = {"on": True}

    async def flaky_add(user_id, up, down):
        if failing["on"] and user_id == pid2:
            raise RuntimeError("injected quota failure")
        return await orig_add(user_id, up, down)

    monkeypatch.setattr(runtime.quota, "add", flaky_add)
    _run_pass(runtime)
    assert _total(runtime, pid1) == 300, "healthy user must still be billed"
    assert _total(runtime, pid2) == 0
    snap = asyncio.run(runtime.baselines.get_many(
        ["prereq-cum:acct-1", "prereq-cum:acct-2"]))
    assert snap.get("prereq-cum:acct-1") == (100, 200)
    assert "prereq-cum:acct-2" not in snap, (
        "baseline persisted for the user whose fold failed")

    failing["on"] = False
    _run_pass(runtime)
    assert _total(runtime, pid1) == 300, "first user double-counted"
    assert _total(runtime, pid2) == 700, "failed user's bytes were lost"
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals["prereq-cum"] == (400, 600)


def test_restart_after_partial_fold_never_double_counts(
        runtime, monkeypatch):
    driver = CumulativeDriver()
    runtime.core_manager.attach("prereq-cum", driver, enabled=True)
    pid1 = _mk_account(runtime, "fold-r1", account_id="acct-1")
    pid2 = _mk_account(runtime, "fold-r2", account_id="acct-2")
    CumulativeDriver.backend_counters["acct-1"] = (100, 200)
    CumulativeDriver.backend_counters["acct-2"] = (300, 400)

    orig_add = runtime.quota.add

    async def flaky_add(user_id, up, down):
        if user_id == pid2:
            raise RuntimeError("injected quota failure")
        return await orig_add(user_id, up, down)

    monkeypatch.setattr(runtime.quota, "add", flaky_add)
    _run_pass(runtime)
    monkeypatch.undo()

    # --- process restart: fresh driver memory + persisted baselines ---
    from app.platform import usage_recorder
    runtime.core_manager.attach("prereq-cum", CumulativeDriver(), enabled=True)
    asyncio.run(usage_recorder.restore_baselines(runtime))
    _run_pass(runtime)
    assert _total(runtime, pid1) == 300, "restart replayed a credited user"
    assert _total(runtime, pid2) == 700, "restart lost the uncredited user"


# --------------------------------------------------------------------- #
# H2 — node deltas: buffered panel-side, acknowledged only on success
# --------------------------------------------------------------------- #

def _mk_node(runtime, node_id=5):
    """Journal rows carry a nodes.id FK — the paired node must exist."""
    from app.persistence.models import NodeModel

    def _sync():
        with runtime.session_factory() as s:
            if s.get(NodeModel, node_id) is None:
                s.add(NodeModel(id=node_id, name=f"node-{node_id}",
                                address="192.0.2.5", status="connected"))
                s.commit()

    _sync()


def _node_records():
    return [UsageRecord(core_id="node-core", account_id="n-acct",
                        node_id=5, uplink_bytes=500, downlink_bytes=700)]


def _patch_collect(monkeypatch):
    """Simulate the agent cursor: deltas are returned exactly once."""
    state = {"calls": 0}

    async def fake_collect(runtime):
        state["calls"] += 1
        return _node_records() if state["calls"] == 1 else []

    monkeypatch.setattr("app.nodes.service.collect_node_usage", fake_collect)
    return state


def test_node_delta_fold_failure_is_buffered_and_applied_once(
        runtime, monkeypatch):
    pid = _mk_account(runtime, "node-user", core_id="node-core",
                      account_id="n-acct")
    _mk_node(runtime)
    _patch_collect(monkeypatch)

    async def boom(*args, **kwargs):
        raise RuntimeError("injected journal failure")

    monkeypatch.setattr(runtime.usage_journal, "append", boom)
    _run_pass(runtime)
    assert _total(runtime, pid) == 0

    monkeypatch.undo()
    _run_pass(runtime)  # agent has nothing new — the buffer must deliver
    assert _total(runtime, pid) == 1200, "consumed node deltas were lost"
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals["node-core"] == (500, 700)

    _run_pass(runtime)
    assert _total(runtime, pid) == 1200, "buffered deltas applied twice"


def test_node_quota_failure_keeps_deltas_for_next_tick(
        runtime, monkeypatch):
    pid = _mk_account(runtime, "node-user2", core_id="node-core",
                      account_id="n-acct")
    _mk_node(runtime)
    _patch_collect(monkeypatch)

    orig_add = runtime.quota.add
    failing = {"on": True}

    async def flaky_add(user_id, up, down):
        if failing["on"]:
            raise RuntimeError("injected quota failure")
        return await orig_add(user_id, up, down)

    monkeypatch.setattr(runtime.quota, "add", flaky_add)
    _run_pass(runtime)
    assert _total(runtime, pid) == 0

    failing["on"] = False
    _run_pass(runtime)
    assert _total(runtime, pid) == 1200, "consumed node deltas were lost"
    _run_pass(runtime)
    assert _total(runtime, pid) == 1200
