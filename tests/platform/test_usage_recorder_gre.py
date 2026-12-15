"""Recorder fold of INBOUND-LEVEL (ownerless) usage — the GRE home.

GRE is site-to-site: the strongSwan driver emits per-inbound records
keyed ``gre:<tag>`` with no user behind them. Before this closure the
production recorder only read user-filtered accounts and dropped
ownerless records by design, so GRE traffic was silently never
recorded. These tests pin the designed home:

* the recorder requests the driver's declared inbound ids in the same
  pass as user accounts and folds them into the usage journal with
  ``user_id = NULL`` (no quota — there is no user to bill);
* the journal is the store behind ``totals_by_core()`` — the exact read
  path of ``GET /zagros/cores/traffic/totals``, which backs both the
  Cores totals and the Inbounds row traffic figure;
* baselines persist under ``strongswan:gre:<tag>`` and a simulated
  restart (fresh driver + restore_baselines) folds the same cumulative
  counters exactly zero more times.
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


class FakeStrongSwanBackend:
    """In-memory backend: kernel GRE counters + IKE sessions, no host."""

    def __init__(self):
        self.running = True
        self.sessions = []
        self.gre = {}          # tag -> (rx, tx) cumulative kernel counters
        self.gre_up = set()
        self.pki = {"ca_crt": "CA", "server_crt": "SRV", "server_key": "KEY"}

    def install_packages(self): return "installed"
    def verify_installation(self): return None
    def ensure_pki(self, server_id): return {"ca_crt": "CA", "server_crt": "SRV"}
    def read_pki(self): return dict(self.pki)
    def store_pki(self, material): return sorted(material)
    def configure(self, conf, material): self.configured = conf
    def load_config(self): return None
    def start(self): self.running = True
    def stop(self): self.running = False
    def purge(self): self.running = False
    def is_running(self): return self.running
    def version(self): return "6.0.1"
    def metrics(self):
        from app.cores.types import CoreMetrics
        return CoreMetrics()
    def logs(self, tail=200): return []
    def list_sessions(self): return list(self.sessions)
    def terminate_account(self, account_id): return None
    def ensure_gre_tunnel(self, spec): self.gre_up.add(spec["tag"])
    def remove_gre_tunnel(self, tag): self.gre_up.discard(tag)
    def gre_counters(self, tag): return self.gre.get(tag)
    def gre_is_up(self, tag): return tag in self.gre_up


def _gre_inbound(**overrides):
    return {"tag": "gre-branch", "protocol": "gre", "local": "203.0.113.1",
            "remote": "198.51.100.7", "tunnel_local": "10.79.0.1/30",
            "tunnel_remote": "10.79.0.2/30", "mtu": 1400,
            "ipsec_protect": False, "ipsec_psk": "", **overrides}


def _ikev2_inbound(**overrides):
    return {"tag": "ikev2-main", "protocol": "ikev2", "listen": "0.0.0.0",
            "port": 500, "nat_port": 4500, "subnet": "10.78.0.0/24",
            "dns": ["1.1.1.1"], "authentication": "EAP-MSCHAPv2", **overrides}


def _make_driver(backend, inbounds):
    from app.cores.drivers.strongswan.driver import StrongSwanDriver

    return StrongSwanDriver(
        {"work_dir": "/tmp/zg-ss-recorder", "advertise_host": "vpn.example.test",
         "inbounds": inbounds},
        backend=backend)


@pytest.fixture()
def runtime(tmp_path, monkeypatch):
    db = tmp_path / "platform.db"
    env = os.environ.copy()
    env.update({
        "ZAGROS_DATABASE_URL": f"sqlite:///{db}",
        "SQLALCHEMY_DATABASE_URL": f"sqlite:///{db.parent / 'legacy.db'}",
        "ZAGROS_SECRET_KEY": "recorder-gre-test-key-0123456789",
        "ZAGROS_ALEMBIC_INI": str(ROOT / "alembic.ini"),
    })
    for var in env:
        if var in ("ZAGROS_DATABASE_URL", "SQLALCHEMY_DATABASE_URL",
                   "ZAGROS_SECRET_KEY", "ZAGROS_ALEMBIC_INI"):
            monkeypatch.setenv(var, env[var])
    _migrate(env)

    from app.platform.runtime import PlatformRuntime

    rt = PlatformRuntime.from_env()
    rt.verify_schema()
    yield rt
    for var in ("ZAGROS_DATABASE_URL", "SQLALCHEMY_DATABASE_URL",
                "ZAGROS_SECRET_KEY", "ZAGROS_ALEMBIC_INI"):
        monkeypatch.delenv(var, raising=False)


def _journal_rows(runtime):
    from sqlalchemy import select

    from app.persistence.models import UsageRecordModel

    with runtime.session_factory() as s:
        return list(s.execute(select(UsageRecordModel)).scalars().all())


def test_gre_records_fold_onto_inbound_and_core_totals(runtime):
    """(a)+(b): a GRE-only core — no users at all — still records."""
    from app.platform import usage_recorder

    backend = FakeStrongSwanBackend()
    driver = _make_driver(backend, [_gre_inbound()])
    runtime.core_manager.attach("strongswan", driver, enabled=True)

    backend.gre = {"gre-branch": (5000, 7000)}
    applied = asyncio.run(usage_recorder.record_once(runtime))
    assert applied == 1

    # (b) the API's own read path: /zagros/cores/traffic/totals serves
    # usage_journal.totals_by_core() — GRE bytes are in the core total,
    # which is also the single-inbound row's traffic figure.
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals.get("strongswan") == (5000, 7000)

    # the journal row itself is ownerless BY DESIGN (user_id NULL),
    # keyed by the inbound's synthetic account id
    rows = _journal_rows(runtime)
    assert len(rows) == 1
    assert rows[0].user_id is None
    assert rows[0].core_id == "strongswan"
    assert rows[0].account_id == "gre:gre-branch"
    assert (rows[0].uplink_bytes, rows[0].downlink_bytes) == (5000, 7000)

    # baseline persisted under the same core:account key shape as users
    snap = asyncio.run(runtime.baselines.get_many(["strongswan:gre:gre-branch"]))
    assert snap["strongswan:gre:gre-branch"] == (5000, 7000)

    # same cumulative counters next tick: nothing re-folds
    assert asyncio.run(usage_recorder.record_once(runtime)) == 0
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals.get("strongswan") == (5000, 7000)


def test_gre_fold_is_restart_safe_via_persisted_baselines(runtime):
    """(a) restart: fresh driver + restore_baselines → same counters
    fold ZERO additional bytes; only post-restart growth counts."""
    from app.platform import usage_recorder

    backend = FakeStrongSwanBackend()
    runtime.core_manager.attach(
        "strongswan", _make_driver(backend, [_gre_inbound()]), enabled=True)
    backend.gre = {"gre-branch": (5000, 7000)}
    assert asyncio.run(usage_recorder.record_once(runtime)) == 1

    # --- panel restart: brand-new driver instance, empty trackers ---
    runtime.core_manager.attach(
        "strongswan", _make_driver(backend, [_gre_inbound()]), enabled=True)
    asyncio.run(usage_recorder.restore_baselines(runtime))

    assert asyncio.run(usage_recorder.record_once(runtime)) == 0, \
        "restart re-reported GRE counters — double count!"
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals.get("strongswan") == (5000, 7000)

    backend.gre = {"gre-branch": (5500, 7600)}
    assert asyncio.run(usage_recorder.record_once(runtime)) == 1
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals.get("strongswan") == (5500, 7600)


def test_gre_and_user_usage_fold_in_one_pass_without_mixing(runtime):
    """GRE bytes land on the inbound/core; the IKEv2 user's quota sees
    ONLY the user's own bytes in the same recorder pass."""
    from app.cores.drivers.strongswan.stats import IkeSession
    from app.platform import usage_recorder

    backend = FakeStrongSwanBackend()
    driver = _make_driver(backend, [_ikev2_inbound(), _gre_inbound()])
    runtime.core_manager.attach("strongswan", driver, enabled=True)
    pid = runtime.users.upsert_user(username="gre-mixed", status="active")
    runtime.users.upsert_core_account(
        user_id=pid, core_id="strongswan", account_id="1.alice",
        protocol="ikev2", enabled=True, settings={})

    backend.sessions = [IkeSession(
        ike_name="ikev2-ikev2-main", ike_id="7", remote_id="phone",
        remote_eap_id="1.alice", remote_host="192.0.2.55",
        virtual_ip="10.78.0.5", state="ESTABLISHED",
        bytes_in=1000, bytes_out=2000)]
    backend.gre = {"gre-branch": (5000, 7000)}

    applied = asyncio.run(usage_recorder.record_once(runtime))
    assert applied == 2  # one user record + one inbound record

    entry = asyncio.run(runtime.quota.get(pid))
    assert entry.total_bytes == 3000, "user quota must NOT include GRE bytes"
    totals = asyncio.run(runtime.usage_journal.totals_by_core())
    assert totals.get("strongswan") == (6000, 9000), \
        "core total carries user + inbound bytes, each exactly once"

    by_account = {r.account_id: r.user_id for r in _journal_rows(runtime)}
    assert by_account["1.alice"] == pid
    assert by_account["gre:gre-branch"] is None
