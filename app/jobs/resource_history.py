"""Dashboard resource-history sampler (Rebecca-parity item 5).

Every 30 s: one CPU/RAM/disk sample into the capped KV ring read by
``GET /api/zagros/dashboard/resources-history``.  First run is a few
seconds after boot so a fresh install's chart starts filling at once
instead of after the first interval.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psutil

from app import logger, scheduler
from app.platform.resource_history import SAMPLE_INTERVAL_SECONDS, record_sample

# Prime psutil's CPU baseline: the first cpu_percent(interval=None) in a
# process returns 0.0, which would draw a fake dip at the chart's left edge.
psutil.cpu_percent(interval=None)


def run_resource_history_sample(session_factory=None) -> None:
    if session_factory is None:
        from app.db.base import SessionLocal as session_factory
    try:
        record_sample(session_factory)
    except Exception as exc:  # noqa: BLE001 — a sample must never kill the job
        logger.warning("resource history sample failed: %s", exc)


scheduler.add_job(
    run_resource_history_sample, "interval",
    seconds=SAMPLE_INTERVAL_SECONDS,
    id="dashboard_resource_history",
    coalesce=True, max_instances=1,
    next_run_time=datetime.now(timezone.utc) + timedelta(seconds=5),
)
logger.info("dashboard resource history sampler scheduled (%ds)",
            SAMPLE_INTERVAL_SECONDS)
