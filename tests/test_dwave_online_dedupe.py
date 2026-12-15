"""the operator's ruling (D-wave additional check): "online users" — and the
per-core account counts presented next to them — must count UNIQUE
USERS, never connections. One person holding accounts on 10 inbounds
and connected on all of them is ONE user.

Audit result (see the D-wave ledger): every panel surface that
reports online USERS already dedupes by identity (presence states are
a per-username dict; dashboard/legacy totals count user ROWS by
``online_at``; the Clients ``online_total`` counts user rows whose
username is in the online set; ip_limits publishes a SET of user
ids). The one violation: WireGuard core metrics set
``active_accounts = len(dump.peers)`` — a peer exists PER INTERFACE,
so one account served by two WG inbounds counted twice, and relay
chain peers (infrastructure, not people) counted as accounts.
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "cores"))

from test_wireguard_driver import (  # noqa: E402
    KEY_ALICE,
    KEY_BOB,
    KEY_CHAIN,
    KEY_SERVER,
    _account,
    _driver,
)

# alice's SAME key on two interfaces (two inbounds), bob on one,
# plus a relay chain peer that is not a user at all.
DUMP_TWO_INTERFACES = (
    "mzwg0\tServerPriv\t{srv}\t51820\toff\n"
    "mzwg1\tServerPriv\t{srv}\t51821\toff\n"
    "mzwg0\t{alice}\t(none)\t198.51.100.7:60123\t10.66.66.2/32\t1999999999\t100\t200\t0\n"
    "mzwg1\t{alice}\t(none)\t198.51.100.7:60124\t10.66.67.2/32\t1999999999\t300\t400\t0\n"
    "mzwg0\t{bob}\t(none)\t(none)\t10.66.66.3/32\t0\t0\t0\toff\n"
    "mzwg1\t{chain}\t(none)\t203.0.113.1:51821\t10.66.67.1/32\t1999999999\t500\t600\t0\n"
).format(srv=KEY_SERVER, alice=KEY_ALICE, bob=KEY_BOB, chain=KEY_CHAIN)


def test_wg_status_counts_each_account_once_across_inbounds():
    async def run():
        driver, backend = _driver(dump=DUMP_TWO_INTERFACES)
        await driver.start()
        await driver.create_account(_account(
            1, "alice", settings={"public_key": KEY_ALICE, "private_key": "priv-a"}))
        await driver.create_account(_account(
            2, "bob", settings={"public_key": KEY_BOB, "private_key": "priv-b"}))
        status = await driver.status()
        assert status.metrics is not None
        # 4 peer rows, 3 distinct keys, but only TWO user accounts.
        assert status.metrics.active_accounts == 2

    asyncio.run(run())


def test_wg_backend_metrics_dedupe_peers_by_key():
    from app.cores.drivers.wireguard.backend import LocalWireGuardBackend
    from app.cores.drivers.wireguard.wgtool import parse_wg_dump

    backend = object.__new__(LocalWireGuardBackend)
    backend.dump = lambda: parse_wg_dump(DUMP_TWO_INTERFACES)  # type: ignore[method-assign]
    metrics = backend.metrics()
    # alice counted once despite two interfaces (chain key is a
    # distinct key at this level; the driver refines to accounts).
    assert metrics.active_accounts == 3
