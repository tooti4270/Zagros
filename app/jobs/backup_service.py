"""Scheduler shim for the scheduled backup service.

A lightweight tick decides *whether* the configured schedule is due — the
archive itself is built by :mod:`app.platform.backup_service`. Presets and
operator-written cron expressions go through the same matcher, read in the
configured wall-clock zone (Asia/Tehran by default), so "daily at 3" means
03:00 Tehran.  Delivery credentials are NOT part of due-ness: with no
alert bot configured the archive is still built and kept locally.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app import logger, scheduler
from app.platform.backup_service import cron_matches

_TICK_SECONDS = 60
_GRACE_MINUTES = 5   # a late tick must still fire the due run


def due_minute(settings, now: datetime) -> datetime | None:
    """The schedule minute this tick answers, or None when not due.

    ``now`` is UTC; matching happens in the settings zone.  A tick up to
    ``_GRACE_MINUTES`` late still answers the same minute, and that
    minute's epoch is what the double-fire guard records — so the grace
    window can never produce a second archive.
    """
    if not settings.enabled:
        return None
    expression = settings.cron_expression()
    local = now.astimezone(settings.tzinfo()).replace(second=0, microsecond=0)
    for offset in range(_GRACE_MINUTES):
        moment = local - timedelta(minutes=offset)
        if cron_matches(expression, moment):
            return moment
    return None


def _due(settings, now: datetime) -> bool:
    return due_minute(settings, now) is not None


def run_scheduled_backup() -> None:
    """Sync entry point — safe no-op without a platform runtime."""
    try:
        import app as _app

        runtime = getattr(_app.app.state, "zagros", None)
    except Exception:  # noqa: BLE001 — jobs must never crash the scheduler
        runtime = None
    if runtime is None:
        return
    try:
        _tick(runtime)
    except Exception as exc:  # noqa: BLE001
        logger.error(f"backup service tick failed: {exc}")


def _tick(runtime, now: datetime | None = None) -> dict | None:
    from app.platform.backup_service import run_once

    store = getattr(runtime, "backup_service", None)
    if store is None:
        return None
    settings, state = store.load()
    if not settings.enabled:
        return None
    now = now or datetime.now(timezone.utc)
    minute = due_minute(settings, now)
    if minute is None:
        return None
    scheduled_for = minute.timestamp()
    if state.last_scheduled_for and \
            abs(float(state.last_scheduled_for) - scheduled_for) < 1:
        return None  # this schedule minute already ran (grace re-tick)
    logger.info("backup service: scheduled run starting")
    result = run_once(runtime, scheduled_for=scheduled_for)
    logger.info(f"backup service: run finished — {result.get('ok')} "
                f"{result.get('archive', '')} delivered={result.get('delivered')} "
                f"source={result.get('delivery_source', '')}")
    return result


scheduler.add_job(run_scheduled_backup, "interval", seconds=_TICK_SECONDS,
                  coalesce=True, max_instances=1,
                  id="backup_service", replace_existing=True)
