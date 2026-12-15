"""CPU / RAM / disk history for the dashboard (Rebecca-parity item 5).

One small sample every 30 seconds, kept as a capped ring in the platform
``settings`` KV table (key ``dashboard.resource_history.v1``) — no new
table, survives panel restarts, and the whole 48 h window is a few
hundred KB of JSON rewritten in place.  Reads downsample to at most
``MAX_POINTS`` averaged points so the chart payload stays tiny however
long the panel has been up.

Percentages are what the chart draws; the raw byte totals ride along so
the UI can label "used / total" without a second source.  CPU is the
host-wide psutil figure — the same number ``/api/system`` already shows
(the panel container shares the host CPU accounting).
"""
from __future__ import annotations

import os
import time
from typing import Any

import psutil

KV_KEY = "dashboard.resource_history.v1"
SAMPLE_INTERVAL_SECONDS = 30
HORIZON_SECONDS = 48 * 3600
MAX_STORED_POINTS = 6000          # 48 h at 30 s = 5760, plus slack
MAX_POINTS = 240                  # chart payload ceiling after averaging


def _disk_path() -> str:
    return os.environ.get("ZAGROS_DISK_PATH") or "/"


def sample_resources(*, now: float | None = None) -> dict[str, Any]:
    """One live sample.  ``cpu_percent(interval=None)`` measures since the
    previous call in this process — the sampler job primes it at import
    and then calls every 30 s, so each value is a true 30 s average."""
    mem = psutil.virtual_memory()
    try:
        disk = psutil.disk_usage(_disk_path())
        disk_used, disk_total = int(disk.used), int(disk.total)
    except OSError:
        disk_used = disk_total = 0
    return {
        "t": int(now if now is not None else time.time()),
        "cpu": round(float(psutil.cpu_percent(interval=None)), 1),
        "mem": round(mem.used / mem.total * 100, 1) if mem.total else 0.0,
        "disk": round(disk_used / disk_total * 100, 1) if disk_total else 0.0,
        "mem_used": int(mem.used),
        "mem_total": int(mem.total),
        "disk_used": disk_used,
        "disk_total": disk_total,
    }


def append_sample(points: list[dict], sample: dict, *,
                  horizon: int = HORIZON_SECONDS,
                  cap: int = MAX_STORED_POINTS) -> list[dict]:
    """Ring-append: same-second sample replaces, old points fall off."""
    kept = [p for p in points
            if isinstance(p, dict) and int(p.get("t") or 0) != sample["t"]
            and int(p.get("t") or 0) >= sample["t"] - horizon]
    kept.append(sample)
    kept.sort(key=lambda p: int(p["t"]))
    return kept[-cap:]


def downsample(points: list[dict], max_points: int = MAX_POINTS) -> list[dict]:
    """Average consecutive points into at most ``max_points`` buckets."""
    if len(points) <= max_points:
        return points
    size = -(-len(points) // max_points)  # ceil
    out: list[dict] = []
    for i in range(0, len(points), size):
        chunk = points[i:i + size]
        merged = dict(chunk[-1])  # byte totals: freshest in the bucket
        for key in ("cpu", "mem", "disk"):
            merged[key] = round(
                sum(float(p.get(key) or 0) for p in chunk) / len(chunk), 1)
        out.append(merged)
    return out


def _load_points(session) -> list[dict]:
    from app.persistence.models import SettingModel

    row = session.get(SettingModel, KV_KEY)
    value = row.value_json if row is not None else None
    points = value.get("points") if isinstance(value, dict) else None
    return [p for p in points if isinstance(p, dict)] if points else []


def record_sample(session_factory, sample: dict | None = None) -> dict:
    """Persist one sample (the sampler job's whole job)."""
    from app.persistence.models import SettingModel

    sample = sample or sample_resources()
    with session_factory() as session:
        points = append_sample(_load_points(session), sample)
        row = session.get(SettingModel, KV_KEY)
        if row is None:
            session.add(SettingModel(key=KV_KEY, value_json={"points": points}))
        else:
            row.value_json = {"points": points}
        session.commit()
    return sample


def read_history(session_factory, hours: float = 24, *,
                 now: float | None = None) -> dict[str, Any]:
    """Chart payload: stored points in the window + the current sample.

    ``current`` is the freshest stored point when one is <90 s old (the
    sampler is alive); otherwise a live sample is taken for display only
    — a read never writes, so polling the dashboard cannot fake history.
    """
    now = time.time() if now is None else now
    hours = max(1.0, min(48.0, float(hours or 24)))
    cutoff = now - hours * 3600
    with session_factory() as session:
        stored = _load_points(session)
    points = [p for p in stored if int(p.get("t") or 0) >= cutoff]
    points.sort(key=lambda p: int(p["t"]))
    if points and now - int(points[-1]["t"]) < 90:
        current = points[-1]
    else:
        current = sample_resources(now=now)
    return {
        "generated_at": int(now),
        "hours": hours,
        "sample_interval_seconds": SAMPLE_INTERVAL_SECONDS,
        "current": current,
        "points": downsample(points),
    }
