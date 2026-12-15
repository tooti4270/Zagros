"""Bug hunt §2 L3: WireGuard usage summed a peer's cumulative
counters ACROSS interfaces but kept ONE DeltaTracker baseline keyed
by public key. Removing the peer from one interface dropped the
summed counter, which _delta read as a counter reset — re-emitting
the surviving interface's whole lifetime total as fresh usage.
Baselines are now tracked per (public key, interface) and the
per-interface deltas are summed.
"""
from __future__ import annotations

import asyncio
import importlib.util
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

_spec = importlib.util.spec_from_file_location(
    "wg_harness", ROOT / "tests/cores/test_wireguard_driver.py")
_harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_harness)

KEY_ALICE = _harness.KEY_ALICE
KEY_SERVER = _harness.KEY_SERVER
NOW = int(time.time())

IFACE0 = f"mzwg0\tServerPriv\t{KEY_SERVER}\t51820\toff\n"
IFACE1 = f"mzwg1\tServerPriv\t{KEY_SERVER}\t51821\toff\n"
PEER0 = (f"mzwg0\t{KEY_ALICE}\t(none)\t198.51.100.7:60123\t10.66.66.2/32\t"
         f"{NOW - 10}\t1000\t2000\t0\n")
PEER1 = (f"mzwg1\t{KEY_ALICE}\t(none)\t198.51.100.7:60124\t10.77.77.2/32\t"
         f"{NOW - 10}\t4000\t8000\t0\n")
PEER0_GREW = PEER0.replace("\t1000\t2000\t", "\t1100\t2100\t")

DUMP_BOTH = IFACE0 + PEER0 + IFACE1 + PEER1
DUMP_ONE_LEFT = IFACE0 + PEER0_GREW + IFACE1  # alice removed from mzwg1


def _two_iface_driver(dump: str):
    backend = _harness.FakeWireGuardBackend(dump)
    settings = {
        "work_dir": tempfile.mkdtemp(prefix="mzwg-l3-"),
        "advertise_host": "127.0.0.1",
        "allow_loopback_advertise": True,
        "listeners": [
            {"interface": "mzwg0", "port": 51820, "subnet": "10.66.66.0/24"},
            {"interface": "mzwg1", "port": 51821, "subnet": "10.77.77.0/24"},
        ],
    }
    from app.cores.drivers.wireguard import WireGuardDriver

    return WireGuardDriver(settings, backend=backend), backend


def test_removing_peer_from_one_interface_does_not_rebill_the_other():
    async def run():
        driver, backend = _two_iface_driver(DUMP_BOTH)
        await driver.start()
        await driver.create_account(_harness._account(
            1, "alice", settings={"public_key": KEY_ALICE,
                                  "private_key": "p"}))
        records = await driver.get_usage()
        by_id = {r.account_id: r for r in records}
        assert by_id["1.alice"].uplink_bytes == 1000 + 4000
        assert by_id["1.alice"].downlink_bytes == 2000 + 8000

        backend.dump_text = DUMP_ONE_LEFT
        # the fake's per-listener children share dump_text via family
        for child in backend.family:
            child.dump_text = DUMP_ONE_LEFT
        records = await driver.get_usage()
        by_id = {r.account_id: r for r in records}
        # only mzwg0's real growth counts — NOT its whole lifetime again
        assert by_id["1.alice"].uplink_bytes == 100, by_id["1.alice"]
        assert by_id["1.alice"].downlink_bytes == 100, by_id["1.alice"]

    asyncio.run(run())
