"""Scheduler shim for the cross-core usage recorder (app.platform.usage_recorder).

Folds every configured core's per-account usage deltas into the ONE shared
quota the user actually has: legacy ``used_traffic`` (the master counter all
review/quota flows enforce) + the platform quota/journal. Business logic
lives in the recorder service; drivers only report counters.
"""
from __future__ import annotations

from app import logger, scheduler
from app.platform.usage_recorder import record_core_usages

# A 60-second sweep (optimize/perf P1: was 30 s) folds usage into quotas
# up to a minute late. That is only safe because destructive core
# operations flush first: many provider counters live solely in the
# daemon's memory, so a core restart/stop/reconfigure between sweeps
# would otherwise lose the uncollected tail permanently — the
# flush-and-hold gate in app.platform.usage_recorder
# (destructive_core_op) bills it before the counters die and holds the
# recorder pass lock across the operation, which also makes this sweep
# skip ticks while a destructive op runs. Keeping SoftEther management
# sampling away from a 10-second hot loop is important for long-lived SSTP
# data streams on small VPS instances.
_USAGE_SWEEP_SECONDS = 60
scheduler.add_job(record_core_usages, 'interval',
                  seconds=_USAGE_SWEEP_SECONDS,
                  id='core_usage_recorder',
                  coalesce=True, max_instances=1)

logger.info("unified all-core usage recorder scheduled (%ss)",
            _USAGE_SWEEP_SECONDS)
