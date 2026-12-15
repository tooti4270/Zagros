"""Bug hunt §3 H3: OpenVPN interim polls for ALL of a user's sessions
shared one tracker key (cn, "*"), so two devices of the same user
interleaved their cumulative counters into one baseline — every poll
looked like a counter reset and re-emitted full counters — and a
disconnect final closed the shared key, destroying the still-live
session's baseline (its next poll re-emitted everything again).

Correct behaviour: interim deltas are tracked per real session_key;
a final closes only its own session's baseline.
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "cores"))

from test_openvpn_driver import (  # noqa: E402
    DisconnectRecord,
    FakeBackend,
    OpenVPNDriver,
    _account,
)

HEADER = (
    "TITLE\tOpenVPN 2.5.9\n"
    "TIME\tMon Aug  3 12:00:00 2026\t1785758400\n"
    "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address"
    "\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername"
    "\tClient ID\tPeer ID\tData Channel Cipher\n"
)


def _status(*rows: str) -> str:
    return HEADER + "".join(rows) + "END"


def _row(ip: str, virt: str, recv: int, sent: int, since: str, cid: int) -> str:
    return (
        f"CLIENT_LIST\t1.alice\t{ip}\t{virt}\t\t{recv}\t{sent}\t{since}"
        f"\t1785758341\t1.alice\t{cid}\t0\tAES-256-GCM\n"
    )


S1 = ("203.0.113.5:51234", "10.8.0.6", "Mon Aug  3 11:59:01 2026", 5)
S2 = ("203.0.113.9:22222", "10.8.0.7", "Mon Aug  3 11:59:30 2026", 7)


def _totals(records) -> tuple[int, int]:
    return (
        sum(r.uplink_bytes for r in records if r.account_id == "1.alice"),
        sum(r.downlink_bytes for r in records if r.account_id == "1.alice"),
    )


def test_two_sessions_of_one_user_account_exactly():
    backend = FakeBackend(_status(
        _row(*S1[:2], 1000, 500, S1[2], S1[3]),
        _row(*S2[:2], 300, 200, S2[2], S2[3]),
    ))
    driver = OpenVPNDriver(backend=backend)

    async def main():
        await driver.create_account(_account())
        # tick 1: both sessions report their counters once
        assert _totals(await driver.get_usage()) == (1300, 700)
        # tick 2: S1 grows +600/+0, S2 grows +600/+60
        backend.status_text = _status(
            _row(*S1[:2], 1600, 500, S1[2], S1[3]),
            _row(*S2[:2], 900, 260, S2[2], S2[3]),
        )
        assert _totals(await driver.get_usage()) == (1200, 60)
        # S1 disconnects with authoritative final 1700/550 (+100/+50 over
        # its last interim); S2 is still live and unchanged.
        backend.disconnects.append(DisconnectRecord(
            common_name="1.alice", bytes_received=1700, bytes_sent=550,
            duration_seconds=420, ended_at=1785758999,
        ))
        backend.status_text = _status(_row(*S2[:2], 900, 260, S2[2], S2[3]))
        assert _totals(await driver.get_usage()) == (100, 50)
        # tick 4: S2 grows +100/+40 — its baseline must have survived
        # S1's final (pre-fix the shared key was popped and the whole
        # 1000/300 was re-emitted).
        backend.status_text = _status(_row(*S2[:2], 1000, 300, S2[2], S2[3]))
        assert _totals(await driver.get_usage()) == (100, 40)
        # grand total across all ticks == S1 final + S2 current
        # (1700/550 + 1000/300) is asserted implicitly by the tick sums:
        # 1300+1200+100+100 == 2700 uplink; 700+60+50+40 == 850 downlink.

    asyncio.run(main())


def test_multi_session_snapshot_restore_keeps_account_total():
    backend = FakeBackend(_status(
        _row(*S1[:2], 1000, 500, S1[2], S1[3]),
        _row(*S2[:2], 300, 200, S2[2], S2[3]),
    ))
    driver = OpenVPNDriver(backend=backend)

    async def main():
        await driver.create_account(_account())
        assert _totals(await driver.get_usage()) == (1300, 700)
        snapshot = driver.usage_tracker_snapshot(["1.alice"])
        assert snapshot == {"1.alice": (1300, 700)}

        restarted_backend = FakeBackend(backend.status_text)
        restarted = OpenVPNDriver(backend=restarted_backend)
        await restarted.create_account(_account())
        restarted.restore_usage_baselines(snapshot)
        # same counters after restart: nothing new to emit
        assert _totals(await restarted.get_usage()) == (0, 0)

    asyncio.run(main())
