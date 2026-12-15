"""OpenConnect (ocserv) driver: rendering, provisioning, occtl stats, ledger."""
from __future__ import annotations

import pytest

from app.cores.drivers.openconnect.accounting import OpenConnectAccountingLedger
from app.cores.drivers.openconnect.capabilities import provider_capability
from app.cores.drivers.openconnect.driver import OpenConnectDriver
from app.cores.drivers.openconnect.stats import OcservSession, parse_occtl_users
from app.cores.exceptions import CoreError
from app.cores.types import CoreMetrics, UserAccount


class Backend:
    def __init__(self, tmp_path):
        self.work_dir = str(tmp_path)
        self.passwd_path = str(tmp_path / "ocpasswd")
        self.socket_path = str(tmp_path / "ocserv.sock")
        self.occtl_socket_path = str(tmp_path / "occtl.sock")
        self.pid_path = str(tmp_path / "ocserv.pid")
        self.hook_path = str(tmp_path / "disconnect-hook.py")
        self.accounting_path = str(tmp_path / "accounting.sqlite3")
        self.running = False
        self.configured = None
        self.disconnected = []
        self.session_rows = []

    def install_packages(self): return "installed"
    def verify_installation(self): return None
    def ensure_server_cert(self, server_id):
        return {"cert_path": "/srv/server.crt", "key_path": "/srv/server.key"}
    def hash_password(self, password): return "$6$fakesalt$" + password[::-1]
    def configure(self, config, passwd, hook): self.configured = (config, passwd, hook)
    def start(self): self.running = True
    def stop(self): self.running = False
    def purge(self): self.running = False
    def is_running(self): return self.running
    def version(self): return "1.3.0"
    def metrics(self): return CoreMetrics()
    def logs(self, tail=200): return []
    def sessions(self): return list(self.session_rows)
    def disconnect_account(self, account_id): self.disconnected.append(account_id)


def make_driver(tmp_path, **overrides):
    backend = Backend(tmp_path)
    settings = {"work_dir": str(tmp_path), "advertise_host": "vpn.example.test",
                "inbounds": [], **overrides}
    driver = OpenConnectDriver(
        settings, backend=backend,
        ledger=OpenConnectAccountingLedger(backend.accounting_path))
    return driver, backend


def inbound(**overrides):
    return {"tag": "oc-main", "protocol": "openconnect", "listen": "0.0.0.0",
            "port": 443, "subnet": "10.80.0.0/24", "dns": ["1.1.1.1"],
            "max_same_clients": 1, "full_tunnel": True, **overrides}


def account(password="safe-password"):
    return UserAccount(user_id=1, username="alice", account_id="1.alice",
                       protocol="openconnect", settings={"password": password})


def test_provider_identity():
    meta = OpenConnectDriver.metadata
    assert meta.id == "openconnect" and meta.protocols == ["openconnect"]
    assert meta.studio_max_inbounds == 1
    cap = provider_capability(installed=False)
    assert cap["engine"] == "ocserv" and cap["state"] == "not_installed"
    assert "exactly once" in cap["accounting"]


@pytest.mark.parametrize("change,reason", [
    ({"port": 0}, "between 1 and 65535"),
    ({"protocol": "anyconnect"}, "only protocol='openconnect'"),
    ({"subnet": "8.8.0.0/24"}, "private IPv4"),
    ({"max_same_clients": -1}, ">= 0"),
])
def test_negative_validation(tmp_path, change, reason):
    driver, _ = make_driver(tmp_path)
    errors = driver.validate_studio_document({"inbounds": [inbound(**change)]})
    assert errors and reason in errors[0]


def test_multiple_inbounds_rejected(tmp_path):
    driver, _ = make_driver(tmp_path)
    errors = driver.validate_studio_document(
        {"inbounds": [inbound(), inbound(tag="oc-two", port=8443)]})
    assert errors and "one listener" in errors[0]


@pytest.mark.asyncio
async def test_config_and_passwd_rendering(tmp_path):
    driver, backend = make_driver(tmp_path, inbounds=[inbound()])
    item = account(password="")
    await driver.create_account(item)
    assert item.settings["password"]  # generated and written back
    config, passwd, hook = backend.configured
    assert 'auth = "plain[passwd=' in config
    assert "tcp-port = 443" in config and "udp-port = 443" in config
    assert "server-cert = /srv/server.crt" in config
    assert "max-same-clients = 1" in config
    assert "route = default" in config
    assert "disconnect-script" in config
    # passwd carries the hash, never the plaintext
    assert passwd.startswith("# Zagros-owned")
    expected_hash = "$6$fakesalt$" + item.settings["password"][::-1]
    assert f"1.alice:*:{expected_hash}" in passwd
    assert item.settings["password"] not in passwd.replace(expected_hash, "")
    assert "hook_from_environment" in hook


@pytest.mark.asyncio
async def test_suspend_disconnects_and_removes_from_passwd(tmp_path):
    driver, backend = make_driver(tmp_path, inbounds=[inbound()])
    item = account()
    await driver.create_account(item)
    await driver.suspend_account(item.account_id)
    assert "1.alice" not in backend.configured[1]
    assert item.account_id in backend.disconnected
    await driver.delete_account(item.account_id)
    assert item.account_id not in driver._accounts


_OCCTL_JSON = """[
  {"ID": 12, "Username": "1.alice", "vhost": "", "Device": "vpns0",
   "MTU": "1434", "Remote IP": "192.0.2.55", "IPv4": "10.80.0.5",
   "IPv6": "", "RX": "1500", "TX": "2500",
   "Average RX": "1.0 KB/s", "Average TX": "2.0 KB/s",
   "raw_connected_at": 1700000000}
]"""


def test_parse_occtl_users_documented_json():
    sessions = parse_occtl_users(_OCCTL_JSON)
    assert len(sessions) == 1
    session = sessions[0]
    assert session.username == "1.alice" and session.session_id == "12"
    assert session.rx_bytes == 1500 and session.tx_bytes == 2500
    assert session.virtual_ipv4 == "10.80.0.5"
    assert parse_occtl_users("not json") == []
    assert parse_occtl_users("{}") == []


def test_ledger_interim_and_final_counted_exactly_once(tmp_path):
    ledger = OpenConnectAccountingLedger(str(tmp_path / "acct.sqlite3"))
    session = OcservSession(session_id="12", username="1.alice",
                            rx_bytes=1000, tx_bytes=2000)
    totals = ledger.observe([session])
    assert totals["1.alice"] == (1000, 2000)
    # same counters again: no growth
    assert ledger.observe([session])["1.alice"] == (1000, 2000)
    # final larger than last interim: only the remainder is added
    ledger.record_final("12", "1.alice", 1400, 2600)
    assert ledger.totals()["1.alice"] == (1400, 2600)
    # a replayed identical final for the closed session adds nothing
    ledger.record_final("12", "1.alice", 1400, 2600)
    assert ledger.totals()["1.alice"] == (1400, 2600)
    # ocserv restarts reuse session ids: a different final for id 12 is a
    # NEW session whose counters are counted (delta vs the tombstone,
    # counter-reset semantics)
    ledger.record_final("12", "1.alice", 900, 900)
    assert ledger.totals()["1.alice"] == (2300, 3500)


@pytest.mark.asyncio
async def test_usage_fold_emits_deltas_once(tmp_path):
    driver, backend = make_driver(tmp_path, inbounds=[inbound()])
    backend.running = True
    backend.session_rows = [OcservSession(session_id="12", username="1.alice",
                                      rx_bytes=1000, tx_bytes=2000)]
    first = await driver.get_usage()
    assert len(first) == 1
    assert first[0].uplink_bytes == 1000 and first[0].downlink_bytes == 2000
    assert await driver.get_usage() == []
    backend.session_rows = [OcservSession(session_id="12", username="1.alice",
                                      rx_bytes=1250, tx_bytes=2000)]
    third = await driver.get_usage()
    assert len(third) == 1 and third[0].uplink_bytes == 250


@pytest.mark.asyncio
async def test_delivery_fields_and_secret_redaction(tmp_path):
    driver, _ = make_driver(tmp_path, inbounds=[inbound()])
    item = account()
    await driver.create_account(item)
    cfg = await driver.build_client_config(item)
    assert cfg.payload["server"] == "vpn.example.test"
    assert cfg.payload["port"] == 443
    assert "safe-password" not in repr(cfg)
    profile = await driver.describe_delivery(item)
    fields = profile.sections[0].artifacts[0].fields
    assert {f.key for f in fields} == {"server", "username", "password"}
    assert [f for f in fields if f.key == "password"][0].secret is True


# ---------------------------------------------------------------------- #
# Closure item 2: fold idempotency keyed on session identity             #
# ---------------------------------------------------------------------- #

def test_session_counters_carry_stable_identity(tmp_path):
    ledger = OpenConnectAccountingLedger(str(tmp_path / "acct.sqlite3"))
    ledger.observe([OcservSession(session_id="12", username="1.alice",
                                  rx_bytes=1000, tx_bytes=2000,
                                  connected_at_epoch=1700000000)])
    ledger.record_final("12", "1.alice", 1400, 2600)
    (entry,) = ledger.session_counters()
    assert entry.identity == "1.alice|12|1700000000"
    assert entry.closed and (entry.uplink, entry.downlink) == (1400, 2600)
    # history sums exactly to the ledger totals, per account
    assert ledger.totals()["1.alice"] == (1400, 2600)


def test_session_counters_separate_reused_session_ids(tmp_path):
    ledger = OpenConnectAccountingLedger(str(tmp_path / "acct.sqlite3"))
    ledger.record_final("12", "1.alice", 1400, 2600, connected_at=1700000000)
    # ocserv restarted and reused id 12 for a genuinely new session
    ledger.record_final("12", "1.alice", 900, 900, connected_at=1700003600)
    entries = {e.identity: e for e in ledger.session_counters()}
    assert entries["1.alice|12|1700000000"].downlink == 2600
    assert entries["1.alice|12|1700003600"].uplink == 900
    total = ledger.totals()["1.alice"]
    assert total == (sum(e.uplink for e in entries.values()),
                     sum(e.downlink for e in entries.values()))


def test_hook_derives_connect_epoch_from_duration(tmp_path, monkeypatch):
    import time as time_module

    from app.cores.drivers.openconnect.accounting import hook_from_environment

    path = str(tmp_path / "hook.sqlite3")
    monkeypatch.setenv("USERNAME", "1.alice")
    monkeypatch.setenv("ID", "7")
    monkeypatch.setenv("STATS_BYTES_IN", "100")
    monkeypatch.setenv("STATS_BYTES_OUT", "200")
    monkeypatch.setenv("STATS_DURATION", "3600")
    before = int(time_module.time())
    hook_from_environment(path)
    after = int(time_module.time())
    (entry,) = OpenConnectAccountingLedger(path).session_counters()
    assert entry.closed and (entry.uplink, entry.downlink) == (100, 200)
    assert before - 3600 <= entry.connected_at <= after - 3600


@pytest.mark.asyncio
async def test_reinstall_replay_of_closed_session_folds_zero(tmp_path):
    """(a)+(b): the seq54=seq55 defect — a closed session re-presented by
    a fresh ledger after a core reinstall must add exactly 0, even though
    the new ledger's own identity for it (fresh file, hook-derived
    timestamp with rounding skew) differs from the original ledger's."""
    driver, _ = make_driver(tmp_path, inbounds=[inbound()])
    ledger = driver._accounting_ledger()
    ledger.observe([OcservSession(session_id="12", username="1.alice",
                                  rx_bytes=1000, tx_bytes=2000,
                                  connected_at_epoch=1700000000)])
    ledger.record_final("12", "1.alice", 479426, 38263)
    first = await driver.get_usage()
    assert [(r.uplink_bytes, r.downlink_bytes) for r in first] == [(479426, 38263)]
    assert await driver.get_usage() == []

    # Panel-side fold state (what the recorder persists in the panel DB).
    snapshot = driver.usage_tracker_snapshot(["1.alice"])
    assert snapshot["1.alice"] == (479426, 38263)
    assert snapshot["1.alice::oc-session::12@1700000000"] == (479426, 38263)

    # Container recreated + core reinstalled: NEW driver, NEW empty
    # ledger; only the panel-DB fold state carries over.
    driver2, _ = make_driver(tmp_path / "reinstalled", inbounds=[inbound()])
    driver2.restore_usage_baselines(snapshot)
    ledger2 = driver2._accounting_ledger()
    assert ledger2.totals() == {}
    # ocserv re-presents the same closed session (disconnect final into
    # the fresh ledger; hook-derived connect epoch, +1 s rounding skew).
    ledger2.record_final("12", "1.alice", 479426, 38263,
                         connected_at=1700000001)
    assert ledger2.totals()["1.alice"] == (479426, 38263)
    assert await driver2.get_usage() == []
    assert await driver2.get_usage() == []

    # (c) a genuinely new session after the reinstall — ocserv reused
    # id 12, new connect time — still folds exactly once.
    ledger2.record_final("12", "1.alice", 900, 900, connected_at=1700003600)
    second = await driver2.get_usage()
    assert [(r.uplink_bytes, r.downlink_bytes) for r in second] == [(900, 900)]
    assert await driver2.get_usage() == []


@pytest.mark.asyncio
async def test_recreated_ledger_replay_of_live_session_folds_growth_only(tmp_path):
    """Interim variant: the ledger is wiped while a session is LIVE; the
    rebuilt ledger re-observes its full cumulative counters, and only
    the growth beyond the already-folded mark may fold."""
    driver, backend = make_driver(tmp_path, inbounds=[inbound()])
    backend.running = True
    backend.session_rows = [OcservSession(
        session_id="12", username="1.alice", rx_bytes=1000, tx_bytes=2000,
        connected_at_epoch=1700000000)]
    first = await driver.get_usage()
    assert [(r.uplink_bytes, r.downlink_bytes) for r in first] == [(1000, 2000)]

    snapshot = driver.usage_tracker_snapshot(["1.alice"])
    driver2, backend2 = make_driver(tmp_path / "reinstalled", inbounds=[inbound()])
    driver2.restore_usage_baselines(snapshot)
    backend2.running = True
    backend2.session_rows = [OcservSession(
        session_id="12", username="1.alice", rx_bytes=1400, tx_bytes=2600,
        connected_at_epoch=1700000000)]
    second = await driver2.get_usage()
    assert [(r.uplink_bytes, r.downlink_bytes) for r in second] == [(400, 600)]
    assert await driver2.get_usage() == []


@pytest.mark.asyncio
async def test_legacy_account_baseline_seed_is_absorbed_not_reemitted(tmp_path):
    """Upgrade path: a pre-identity panel restored ONLY an account-level
    baseline.  The seed is absorbed by session deltas (oldest first) and
    never re-emitted; bytes beyond it fold normally."""
    driver, backend = make_driver(tmp_path, inbounds=[inbound()])
    driver.restore_usage_baselines({"1.alice": (500, 700)})
    backend.running = True
    backend.session_rows = [OcservSession(
        session_id="12", username="1.alice", rx_bytes=300, tx_bytes=900,
        connected_at_epoch=1700000000)]
    first = await driver.get_usage()
    # 300 up fully absorbed by the seed; 900 down = 700 seed + 200 new
    assert [(r.uplink_bytes, r.downlink_bytes) for r in first] == [(0, 200)]
    backend.session_rows = [OcservSession(
        session_id="13", username="1.alice", rx_bytes=600, tx_bytes=100,
        connected_at_epoch=1700001000)]
    second = await driver.get_usage()
    # remaining seed (200 up, 0 down) absorbs part of the new session
    assert [(r.uplink_bytes, r.downlink_bytes) for r in second] == [(400, 100)]
    # snapshot round-trips: account total = everything the panel has
    # ever credited (500/700 legacy seed + 400/300 emitted since)
    snapshot = driver.usage_tracker_snapshot(["1.alice"])
    assert snapshot["1.alice"] == (900, 1000)


@pytest.mark.asyncio
async def test_install_and_studio_roundtrip(tmp_path):
    driver, backend = make_driver(tmp_path)
    await driver.install()
    assert backend.configured is not None
    await driver.apply_studio_document({"inbounds": [inbound(port=8443)]})
    assert driver.export_config_document()["inbounds"][0]["port"] == 8443
    backend.running = True
    await driver.apply_studio_document({"inbounds": []})
    assert driver.export_config_document() == {"inbounds": []}


def test_ledger_migrates_legacy_schema_without_connected_at(tmp_path):
    """Regression: ledgers written before session identity existed have
    active/closed tables WITHOUT connected_at and no session_history.
    Opening such a ledger must add the columns before the backfill
    SELECTs them (the original order crashed every hook/driver read on
    upgraded installs, silently freezing OpenConnect accounting)."""
    import sqlite3

    path = str(tmp_path / "legacy.sqlite3")
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE totals (
            account_id TEXT PRIMARY KEY,
            uplink INTEGER NOT NULL DEFAULT 0,
            downlink INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE active (
            session_id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            uplink INTEGER NOT NULL,
            downlink INTEGER NOT NULL
        );
        CREATE TABLE closed (
            session_id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            uplink INTEGER NOT NULL,
            downlink INTEGER NOT NULL
        );
        INSERT INTO closed VALUES('1872', '5.proof.openconnect', 141002, 2434954);
        INSERT INTO totals VALUES('5.proof.openconnect', 141002, 2434954);
        """
    )
    db.commit()
    db.close()

    ledger = OpenConnectAccountingLedger(path)
    ledger.record_final("9999", "5.proof.openconnect", 10, 20, connected_at=1700000000)

    db = sqlite3.connect(path)
    history = db.execute(
        "SELECT account_id, session_id, connected_at, closed "
        "FROM session_history ORDER BY session_id").fetchall()
    assert ("5.proof.openconnect", "1872", 0, 1) in history
    assert ("5.proof.openconnect", "9999", 1700000000, 1) in history
    totals = db.execute(
        "SELECT uplink, downlink FROM totals "
        "WHERE account_id='5.proof.openconnect'").fetchone()
    assert totals == (141002 + 10, 2434954 + 20)
