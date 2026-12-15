"""Fail-closed reconciliation for Application device leases.

Perf (optimize/perf P1): the sweep tick was 5 s. Lease TTLs are 60–300 s
(default 120 s), so a 30 s sweep still removes every expired/revoked lease
at most 30 s after it lapses — and request-time checks remain the primary
enforcement — while cutting sweep invocations 6x.
"""
from __future__ import annotations


from app import logger, scheduler
from app.utils import job_loop


async def _tick(runtime) -> None:
    removed = await runtime.application_connections.sweep()
    if removed:
        logger.info("Application lease sweep removed %d expired/revoked lease(s)",
                    removed)


def application_connection_lease_sweep() -> None:
    try:
        import app as _app
        runtime = getattr(_app.app.state, "zagros", None)
    except Exception:  # noqa: BLE001
        runtime = None
    if runtime is None:
        return
    try:
        job_loop.run(_tick(runtime))
    except Exception as exc:  # noqa: BLE001 — scheduler must survive failures
        logger.warning("Application lease sweep failed: %s", type(exc).__name__)


scheduler.add_job(
    application_connection_lease_sweep, "interval", seconds=30,
    id="application_connection_lease_sweep", coalesce=True, max_instances=1,
)
logger.info("Application connection lease sweep scheduled (30s)")
