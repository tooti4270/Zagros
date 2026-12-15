"""Alert-bot scheduler ticks: health check (60 s) + /status poll (15 s).

Both are no-ops until the operator configures the bot in Settings
(token + chat id + enabled), so an unconfigured panel pays one KV read
per tick and nothing else.  A failure inside a tick is logged (token-free
by construction in ``app.platform.alert_bot``) and never crashes the
scheduler.
"""
from __future__ import annotations

from app import logger, scheduler
from app.platform.alert_bot import (
    CHECK_INTERVAL_SECONDS,
    POLL_INTERVAL_SECONDS,
    AlertBotService,
)
from app.utils import job_loop


def _runtime():
    try:
        import app as _app

        return getattr(_app.app.state, "zagros", None)
    except Exception:  # noqa: BLE001 - jobs must never crash the scheduler
        return None


def alert_bot_check() -> None:
    runtime = _runtime()
    if runtime is None:
        return
    try:
        result = job_loop.run(AlertBotService(runtime).run_check())
    except Exception as exc:  # noqa: BLE001
        logger.warning("alert bot check failed: %s", exc)
        return
    if result.get("sent") or result.get("recovered"):
        logger.info("alert bot: sent=%s recovered=%s",
                    result.get("sent"), result.get("recovered"))


def alert_bot_poll() -> None:
    runtime = _runtime()
    if runtime is None:
        return
    try:
        job_loop.run(AlertBotService(runtime).poll_updates())
    except Exception as exc:  # noqa: BLE001
        logger.warning("alert bot poll failed: %s", exc)


scheduler.add_job(alert_bot_check, "interval",
                  seconds=CHECK_INTERVAL_SECONDS, id="alert_bot_check",
                  coalesce=True, max_instances=1)
scheduler.add_job(alert_bot_poll, "interval",
                  seconds=POLL_INTERVAL_SECONDS, id="alert_bot_poll",
                  coalesce=True, max_instances=1)
logger.info("alert bot scheduled (check %ds, poll %ds)",
            CHECK_INTERVAL_SECONDS, POLL_INTERVAL_SECONDS)
