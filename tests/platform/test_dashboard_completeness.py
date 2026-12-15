"""Rebecca-parity item 5 — dashboard completeness.

Pins: status counters + upload/download split on the snapshot, the
all-core journal totals behind /api/system's bandwidth fields (the
"0 B while live speed works" bug), and the CPU/RAM/disk history ring.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.persistence.models import (
    Base,
    SettingModel,
    UsageAggregateModel,
    UserModel,
    UserUsageModel,
)
from app.platform.resource_history import (
    append_sample,
    downsample,
    read_history,
    record_sample,
)


@pytest.fixture()
def sf(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/dash.db")
    Base.metadata.create_all(engine, tables=[
        SettingModel.__table__, UsageAggregateModel.__table__,
        UserModel.__table__, UserUsageModel.__table__,
    ])
    return sessionmaker(bind=engine)


def _sample(t, cpu=10.0, mem=40.0, disk=30.0):
    return {"t": t, "cpu": cpu, "mem": mem, "disk": disk,
            "mem_used": 4, "mem_total": 10, "disk_used": 3, "disk_total": 10}


# --------------------------------------------------------------------- #
# resource history ring
# --------------------------------------------------------------------- #

def test_append_sample_prunes_horizon_and_dedupes():
    points = [_sample(100), _sample(200)]
    points = append_sample(points, _sample(200, cpu=99.0), horizon=1000)
    assert [p["t"] for p in points] == [100, 200]
    assert points[-1]["cpu"] == 99.0
    points = append_sample(points, _sample(5000), horizon=1000)
    assert [p["t"] for p in points] == [5000]


def test_downsample_averages_and_caps():
    points = [_sample(i * 30, cpu=float(i % 10)) for i in range(1000)]
    out = downsample(points, max_points=100)
    assert len(out) <= 100
    assert out[0]["cpu"] == pytest.approx(4.5)  # mean of 0..9
    assert downsample(points[:5]) == points[:5]


def test_record_and_read_history_roundtrip(sf):
    now = 1_800_000_000
    for i in range(5):
        record_sample(sf, _sample(now - 120 + i * 30, cpu=float(i)))
    payload = read_history(sf, hours=1, now=now)
    assert [p["cpu"] for p in payload["points"]] == [0.0, 1.0, 2.0, 3.0, 4.0]
    assert payload["current"]["t"] == now  # freshest stored point
    # Outside the window the stored points disappear but a live current
    # sample is still reported (read never writes fake history).
    stale = read_history(sf, hours=1, now=now + 7200)
    assert stale["points"] == []
    assert stale["current"]["t"] == now + 7200
    assert stale["current"]["mem_total"] > 0


# --------------------------------------------------------------------- #
# snapshot counters + traffic split
# --------------------------------------------------------------------- #

def test_snapshot_carries_status_counters_and_traffic_split():
    from app.adminapi.dashboard import DashboardService

    class Cores:
        async def status_all(self):
            return []

    class Users:
        async def user_totals(self):
            return {"total": 10, "active": 4, "on_hold": 2, "limited": 1,
                    "expired": 2, "disabled": 1, "online": 3}

        async def quota_alerts(self, *, ratio, limit):
            return []

    class Usage:
        async def usage_by_core(self):
            return {"xray": (100, 900), "wireguard": (50, 450)}

    snap = asyncio.run(DashboardService(Cores(), Users(), Usage()).snapshot())
    assert (snap.users_total, snap.users_active, snap.users_on_hold,
            snap.users_limited, snap.users_expired,
            snap.users_disabled) == (10, 4, 2, 1, 2, 1)
    assert snap.usage_total_bytes == 1500
    assert snap.usage_upload_bytes == 150
    assert snap.usage_download_bytes == 1350


# --------------------------------------------------------------------- #
# /api/system bandwidth totals from the journal
# --------------------------------------------------------------------- #

def test_journal_totals_all_cores_and_reseller_scope(sf):
    from app.platform.statistics import journal_traffic_totals

    with sf() as s:
        s.add(UsageAggregateModel(dimension="system",
                                  uplink_bytes=12_292, downlink_bytes=26_348))
        s.add(UsageAggregateModel(dimension="core:xray",
                                  uplink_bytes=799, downlink_bytes=3_550))
        mine = UserModel(username="mine", status="active", admin_id=7)
        theirs = UserModel(username="theirs", status="active", admin_id=8)
        gone = UserModel(username="gone", status="deleted", admin_id=7)
        s.add_all([mine, theirs, gone])
        s.flush()
        s.add_all([
            UserUsageModel(user_id=mine.id, uplink_bytes=100, downlink_bytes=900),
            UserUsageModel(user_id=theirs.id, uplink_bytes=5, downlink_bytes=5),
            UserUsageModel(user_id=gone.id, uplink_bytes=999, downlink_bytes=999),
        ])
        s.commit()
        # Sudo: the all-core system aggregate, NOT the xray-only legacy row.
        assert journal_traffic_totals(s, None) == (12_292, 26_348)
        # Reseller: only their own live users.
        assert journal_traffic_totals(s, 7) == (100, 900)


def test_journal_totals_missing_tables_falls_back(tmp_path):
    from app.platform.statistics import journal_traffic_totals

    engine = create_engine(f"sqlite:///{tmp_path}/legacy.db")
    with sessionmaker(bind=engine)() as s:
        assert journal_traffic_totals(s, None) is None
