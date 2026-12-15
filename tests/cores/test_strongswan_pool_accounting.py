"""IKEv2 pool-counter accounting: burst tails, IP reuse, resets, restarts.

The old accounting polled swanctl for LIVE CHILD_SA counters, so a
session that burst traffic and disconnected inside one recorder poll
window lost its tail entirely (ledger Block 3: first scripted proof run
folded 0 of 2.19 MB). Accounting now reads cumulative per-pool-IP
nftables counters that persist after SA teardown; these tests pin the
fold semantics of that design.
"""
from __future__ import annotations

import json
import subprocess

import pytest

from app.cores.drivers.strongswan.backend import (
    LocalStrongSwanBackend, NFT_TABLE, pool_counter_addresses,
    render_pool_counter_ruleset,
)
from app.cores.drivers.strongswan.driver import StrongSwanDriver
from app.cores.drivers.strongswan.stats import (
    IkeSession, PoolCounterTracker, parse_nft_pool_counters,
    parse_swanctl_pool_leases,
)
from app.cores.exceptions import CoreError
from app.cores.types import CoreMetrics, UserAccount

ALICE = "1.alice"
BOB = "2.bob"
IP = "10.78.0.5"


# ---------------------------------------------------------------------- #
# parsers                                                                #
# ---------------------------------------------------------------------- #

def _nft_json(rows):
    items = [{"metainfo": {"version": "1.0.9"}},
             {"chain": {"family": "inet", "table": "zagros_ikev2",
                        "name": "forward"}}]
    for field, address, nbytes in rows:
        items.append({"rule": {
            "family": "inet", "table": "zagros_ikev2", "chain": "forward",
            "expr": [
                {"match": {"op": "==",
                           "left": {"payload": {"protocol": "ip",
                                                "field": field}},
                           "right": address}},
                {"counter": {"packets": 7, "bytes": nbytes}},
            ]}})
    return json.dumps({"nftables": items})


def test_parse_nft_pool_counters_maps_directions_per_ip():
    text = _nft_json([("saddr", IP, 1000), ("daddr", IP, 2000),
                      ("saddr", "10.78.0.6", 5), ("daddr", "10.78.0.6", 0)])
    assert parse_nft_pool_counters(text) == {IP: (1000, 2000),
                                             "10.78.0.6": (5, 0)}
    assert parse_nft_pool_counters("not json") is None
    assert parse_nft_pool_counters("{}") is None


_POOLS = """ikev2-ikev2-main
  base    10.78.0.0
  size    254
  online  1
  offline 1
  leases
    10.78.0.5   offline  '1.alice'
    10.78.0.6   online   '2.bob'
"""


def test_parse_swanctl_pool_leases_keeps_offline_identities():
    assert parse_swanctl_pool_leases(_POOLS) == {
        "10.78.0.5": ALICE, "10.78.0.6": BOB}
    assert parse_swanctl_pool_leases("") == {}


# ---------------------------------------------------------------------- #
# tracker semantics                                                      #
# ---------------------------------------------------------------------- #

def test_tracker_burst_session_folds_full_bytes_on_first_sight():
    tracker = PoolCounterTracker()
    # The session connected, moved 2.19 MB and disconnected entirely
    # between polls: the FIRST observation already carries everything.
    out = tracker.observe(IP, ALICE, 900_000, 1_290_000)
    assert out == [(ALICE, 900_000, 1_290_000)]
    # steady state: no replay
    assert tracker.observe(IP, ALICE, 900_000, 1_290_000) == []


def test_tracker_ip_reassignment_splits_at_live_session_counters():
    tracker = PoolCounterTracker()
    assert tracker.observe(IP, ALICE, 1000, 2000) == [(ALICE, 1000, 2000)]
    # Alice bursts 500/700 more and disconnects; Bob takes the IP and his
    # live SA already shows 100/300 of his own. nft total: 1600/3000.
    out = tracker.observe(IP, BOB, 1600, 3000,
                          session_uplink=100, session_downlink=300)
    # Alice's tail (500/700) folds to Alice; Bob's live bytes are NOT
    # folded yet — they fold on his next read via the re-based baseline.
    assert out == [(ALICE, 500, 700)]
    # Bob grows to 400/900 on his SA; nft total becomes 1900/3600.
    out = tracker.observe(IP, BOB, 1900, 3600)
    assert out == [(BOB, 400, 900)]


def test_tracker_ip_reassignment_lease_only_attributes_tail_to_previous():
    tracker = PoolCounterTracker()
    tracker.observe(IP, ALICE, 1000, 2000)
    # Bob holds the lease but has no live session and sent nothing the
    # tracker can separate: the whole delta is Alice's tail.
    out = tracker.observe(IP, BOB, 1600, 3000)
    assert out == [(ALICE, 600, 1000)]
    assert tracker.observe(IP, BOB, 1700, 3100) == [(BOB, 100, 100)]


def test_tracker_counter_reset_never_negative_never_double():
    tracker = PoolCounterTracker()
    tracker.observe(IP, ALICE, 5000, 9000)
    # Table rebuilt / counters restarted: current < baseline is a new
    # generation — the current value is new traffic, folded whole, once.
    assert tracker.observe(IP, ALICE, 300, 400) == [(ALICE, 300, 400)]
    assert tracker.observe(IP, ALICE, 300, 400) == []
    assert tracker.observe(IP, ALICE, 350, 400) == [(ALICE, 50, 0)]


def test_tracker_unknown_owner_holds_bytes_pending():
    tracker = PoolCounterTracker()
    assert tracker.observe(IP, None, 100, 200) == []
    # Once an owner is known the pending bytes fold to them (first epoch).
    assert tracker.observe(IP, ALICE, 100, 200) == [(ALICE, 100, 200)]


def test_tracker_snapshot_restore_resumes_exactly_once():
    tracker = PoolCounterTracker()
    tracker.observe(IP, ALICE, 1000, 2000)
    snapshot = tracker.snapshot()
    assert snapshot == {f"{ALICE}::ikev2::{IP}": (1000, 2000)}
    revived = PoolCounterTracker()
    revived.restore(snapshot)
    assert revived.owner_of(IP) == ALICE
    assert revived.observe(IP, ALICE, 1000, 2000) == []
    assert revived.observe(IP, ALICE, 1250, 2000) == [(ALICE, 250, 0)]
    # junk keys are ignored, never crash a boot-time restore
    revived.restore({"garbage": (1, 2), f"{BOB}::gre::x": (1, 2)})


# ---------------------------------------------------------------------- #
# driver level (fake backend WITH pool counters)                        #
# ---------------------------------------------------------------------- #

class PoolBackend:
    """Minimal strongSwan backend surface + nft pool counters/leases."""

    def __init__(self):
        self.running = True
        self.configured = None
        self.killed = []
        self.sessions = []
        self.counters = {}     # ip -> (up, down); None => nft unavailable
        self.leases = {}
        self.gre = {}
        self.gre_up = set()
        self.pki = {"ca_crt": "CA-PEM", "server_crt": "SRV-PEM",
                    "server_key": "KEY-PEM", "ca_key": "CAKEY-PEM"}

    def install_packages(self): return "installed"
    def verify_installation(self): return None
    def ensure_pki(self, server_id): return {"ca_crt": "CA-PEM", "server_crt": "SRV-PEM"}
    def read_pki(self): return dict(self.pki)
    def store_pki(self, material): self.pki.update(material); return sorted(material)
    def configure(self, conf, material): self.configured, self.material = conf, material
    def load_config(self): return None
    def start(self): self.running = True
    def stop(self): self.running = False
    def purge(self): self.running = False
    def is_running(self): return self.running
    def version(self): return "6.0.1"
    def metrics(self): return CoreMetrics()
    def logs(self, tail=200): return []
    def list_sessions(self): return list(self.sessions)
    def terminate_account(self, account_id): self.killed.append(account_id)
    def ensure_gre_tunnel(self, spec): self.gre_up.add(spec["tag"])
    def remove_gre_tunnel(self, tag): self.gre_up.discard(tag)
    def gre_counters(self, tag): return self.gre.get(tag)
    def gre_is_up(self, tag): return tag in self.gre_up
    def pool_counters(self): return self.counters
    def list_pool_leases(self): return dict(self.leases)


def ikev2_inbound():
    return {"tag": "ikev2-main", "protocol": "ikev2", "listen": "0.0.0.0",
            "port": 500, "nat_port": 4500, "subnet": "10.78.0.0/24",
            "dns": ["1.1.1.1"], "authentication": "EAP-MSCHAPv2"}


def make_pool_driver():
    backend = PoolBackend()
    settings = {"work_dir": "/tmp/zg-ss-pool", "advertise_host": "vpn.example.test",
                "inbounds": [ikev2_inbound()]}
    return StrongSwanDriver(settings, backend=backend), backend


def by_account(records):
    return {r.account_id: (r.uplink_bytes, r.downlink_bytes) for r in records}


@pytest.mark.asyncio
async def test_driver_burst_session_disconnected_between_polls_folds_fully():
    driver, backend = make_pool_driver()
    # No live session at ANY poll — the SA lived and died between them.
    # Only the offline lease + the persistent nft counters remain.
    backend.leases = {IP: ALICE}
    backend.counters = {IP: (900_000, 1_290_000)}
    records = await driver.get_usage()
    assert by_account(records) == {ALICE: (900_000, 1_290_000)}
    assert await driver.get_usage() == []


@pytest.mark.asyncio
async def test_driver_burst_tail_folds_even_with_charon_stopped():
    driver, backend = make_pool_driver()
    backend.leases = {IP: ALICE}
    backend.counters = {IP: (100, 200)}
    await driver.get_usage()
    # charon stops (panel shutdown flush): leases/sessions are gone, the
    # nft counters persist, the tracker remembers the owner.
    backend.running = False
    backend.leases = {}
    backend.counters = {IP: (150, 260)}
    records = await driver.get_usage()
    assert by_account(records) == {ALICE: (50, 60)}


@pytest.mark.asyncio
async def test_driver_ip_reassignment_attributes_bytes_to_the_right_user():
    driver, backend = make_pool_driver()
    backend.leases = {IP: ALICE}
    backend.counters = {IP: (1000, 2000)}
    assert by_account(await driver.get_usage()) == {ALICE: (1000, 2000)}
    # Alice bursts + disconnects; Bob is live on the same IP with his own
    # SA counters (100/300). nft cumulative is now 1600/3000.
    backend.leases = {IP: BOB}
    backend.sessions = [IkeSession(
        ike_name="ikev2-ikev2-main", ike_id="9", remote_id="phone",
        remote_eap_id=BOB, remote_host="192.0.2.77", virtual_ip=IP,
        state="ESTABLISHED", bytes_in=100, bytes_out=300)]
    backend.counters = {IP: (1600, 3000)}
    assert by_account(await driver.get_usage()) == {ALICE: (500, 700)}
    # Bob disconnects too; his full session folds from the nft counters.
    backend.sessions = []
    backend.counters = {IP: (1900, 3600)}
    assert by_account(await driver.get_usage()) == {BOB: (400, 900)}


@pytest.mark.asyncio
async def test_driver_counter_reset_does_not_double_count_or_go_negative():
    driver, backend = make_pool_driver()
    backend.leases = {IP: ALICE}
    backend.counters = {IP: (5000, 9000)}
    assert by_account(await driver.get_usage()) == {ALICE: (5000, 9000)}
    backend.counters = {IP: (300, 400)}  # table rebuilt: generation reset
    assert by_account(await driver.get_usage()) == {ALICE: (300, 400)}
    assert await driver.get_usage() == []


@pytest.mark.asyncio
async def test_driver_recorder_restart_mid_session_folds_exactly_once():
    driver, backend = make_pool_driver()
    backend.leases = {IP: ALICE}
    backend.counters = {IP: (1000, 2000)}
    assert by_account(await driver.get_usage()) == {ALICE: (1000, 2000)}
    # Recorder contract: snapshot after the read, persist, hand back to a
    # FRESH driver at boot (restore_usage_baselines).
    snapshot = driver.usage_tracker_snapshot([ALICE])
    assert snapshot == {f"{ALICE}::ikev2::{IP}": (1000, 2000)}
    assert driver.usage_tracker_snapshot([BOB]) == {}
    driver2, _ = make_pool_driver()
    driver2.restore_usage_baselines(snapshot)
    driver2._backend.counters = {IP: (1000, 2000)}
    driver2._backend.leases = {IP: ALICE}
    assert await driver2.get_usage() == []          # nothing replays
    driver2._backend.counters = {IP: (1400, 2100)}
    assert by_account(await driver2.get_usage()) == {ALICE: (400, 100)}


@pytest.mark.asyncio
async def test_driver_suspend_still_terminates_live_sa_via_swanctl():
    driver, backend = make_pool_driver()
    item = UserAccount(user_id=1, username="alice", account_id=ALICE,
                       protocol="ikev2", settings={"password": "safe-password"})
    await driver.create_account(item)
    await driver.suspend_account(ALICE)
    assert ALICE in backend.killed


@pytest.mark.asyncio
async def test_driver_falls_back_to_live_polling_when_nft_unavailable():
    driver, backend = make_pool_driver()
    backend.counters = None  # nft read failed this tick
    backend.sessions = [IkeSession(
        ike_name="ikev2-ikev2-main", ike_id="7", remote_id="phone",
        remote_eap_id=ALICE, remote_host="192.0.2.55", virtual_ip=IP,
        state="ESTABLISHED", bytes_in=1000, bytes_out=2000)]
    assert by_account(await driver.get_usage()) == {ALICE: (1000, 2000)}
    assert await driver.get_usage() == []


# ---------------------------------------------------------------------- #
# backend: ruleset rendering + counter-preserving ensure                 #
# ---------------------------------------------------------------------- #

def test_pool_counter_addresses_and_ruleset():
    addresses = pool_counter_addresses(["10.78.0.0/30"])
    assert addresses == ["10.78.0.1", "10.78.0.2"]
    ruleset = render_pool_counter_ruleset(["10.78.0.0/30"])
    assert f"table inet {NFT_TABLE}" in ruleset
    assert "hook forward" in ruleset
    assert "ip saddr 10.78.0.1 counter" in ruleset
    assert "ip daddr 10.78.0.2 counter" in ruleset
    with pytest.raises(CoreError, match="shrink the pool subnet"):
        pool_counter_addresses(["10.0.0.0/8"])


class FakeRunner:
    """Records argv; simulates an nft userland with a live table state."""

    def __init__(self):
        self.calls = []
        self.table_ips = None      # None => table does not exist
        self.deleted = 0

    def run(self, argv, input_text=None, check=True, timeout=30):
        self.calls.append((list(argv), input_text))
        out = ""
        rc = 0
        if argv[:2] == ["nft", "-j"]:
            if self.table_ips is None:
                rc, out = 1, ""
            else:
                rows = []
                for ip in sorted(self.table_ips):
                    rows += [("saddr", ip, 0), ("daddr", ip, 0)]
                out = _nft_json(rows)
        elif argv[:3] == ["nft", "delete", "table"]:
            self.deleted += 1
            self.table_ips = None
        elif argv[:2] == ["nft", "-f"]:
            self.table_ips = set()
            for line in (input_text or "").splitlines():
                parts = line.split()
                if len(parts) == 4 and parts[0] == "ip" and parts[3] == "counter":
                    self.table_ips.add(parts[2])
        return subprocess.CompletedProcess(argv, rc, out, "")


def _backend(runner, subnet="10.78.0.0/30"):
    settings = {"work_dir": "/tmp/zg-ss-be", "swanctl_dir": "/tmp/zg-ss-swanctl",
                "inbounds": [{"tag": "ikev2-main", "protocol": "ikev2",
                              "subnet": subnet}]}
    return LocalStrongSwanBackend(settings, runner=runner)


def test_backend_ensure_installs_then_preserves_counters():
    runner = FakeRunner()
    backend = _backend(runner)
    backend.ensure_pool_counters()
    assert runner.table_ips == {"10.78.0.1", "10.78.0.2"}
    assert backend.pool_counters() == {"10.78.0.1": (0, 0), "10.78.0.2": (0, 0)}
    # Second ensure with the same shape: NO delete/recreate — the live
    # counters (and the bytes they hold) survive restarts.
    runner.deleted = 0
    backend.ensure_pool_counters()
    assert runner.deleted == 0
    # A changed pool shape rebuilds (counter reset is the tracker's job).
    backend.settings["inbounds"][0]["subnet"] = "10.78.1.0/30"
    backend.ensure_pool_counters()
    assert runner.table_ips == {"10.78.1.1", "10.78.1.2"}


def test_backend_stop_keeps_table_purge_removes_it():
    runner = FakeRunner()
    backend = _backend(runner)
    backend.ensure_pool_counters()
    runner.deleted = 0
    backend.stop()   # _forwarding no-ops: runner answers rc=0, no iptables
    assert runner.deleted == 0 and runner.table_ips is not None
    backend.purge()
    assert runner.deleted == 1 and runner.table_ips is None


def test_backend_pool_counters_none_when_table_missing():
    runner = FakeRunner()
    backend = _backend(runner)
    assert backend.pool_counters() is None
