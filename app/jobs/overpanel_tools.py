"""Over-Panel §4/§9 tick: WG/AWG watchdog, scheduled Geo, BBR and
anti-spoof re-apply (the latter two only when the operator enabled
them — anti-spoofing is DEFAULT OFF and stays off until switched on).
"""
from __future__ import annotations

from app import logger, scheduler
from app.utils import job_loop

_LAST_WATCHDOG = 0.0


def overpanel_tick() -> None:
    global _LAST_WATCHDOG
    try:
        import app as _app
        runtime = getattr(_app.app.state, "zagros", None)
    except Exception:  # jobs must never crash the scheduler
        runtime = None
    if runtime is None:
        return
    try:
        import time

        from app.platform import overpanel as op

        settings = op.load_watchdog(runtime)
        now = time.monotonic()
        if now - _LAST_WATCHDOG >= settings["interval_seconds"]:
            _LAST_WATCHDOG = now
            job_loop.run(op.watchdog_once(runtime))
            op.reapply_bbr(runtime)
            op.reapply_antispoof(runtime)
        if op.geo_due(runtime):
            logger.info("scheduled geo update starting")
            op.geo_update(runtime)
    except Exception as exc:  # noqa: BLE001
        logger.warning("overpanel tools tick failed: %s", exc)


scheduler.add_job(overpanel_tick, "interval", seconds=60,
                  id="overpanel_tools", replace_existing=True,
                  coalesce=True, max_instances=1)
logger.info("overpanel tools tick scheduled (60s base)")
