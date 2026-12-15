"""One persistent event loop for sync scheduler jobs (optimize/perf P3).

Several APScheduler jobs are sync functions whose real work is a platform
coroutine. They used to call ``asyncio.run()`` on every tick — build a fresh
event loop, run one pass, tear it down — every 5–60 seconds, forever. That
is pure churn on an idle panel, and it also means loop-scoped state can
never survive between ticks.

:func:`run` dispatches the coroutine to a single long-lived loop on a
dedicated daemon thread and blocks the caller until it completes — the
same contract as ``asyncio.run`` (result returned, exceptions re-raised)
without the per-tick setup/teardown. The loop thread is a daemon and the
loop is created lazily, so importing this module costs nothing and test
processes that never run a job never start the thread.
"""
from __future__ import annotations

import asyncio
import threading
from typing import Any, Coroutine, TypeVar

T = TypeVar("T")

_loop: asyncio.AbstractEventLoop | None = None
_lock = threading.Lock()


def _ensure_loop() -> asyncio.AbstractEventLoop:
    global _loop
    if _loop is None:
        with _lock:
            if _loop is None:
                loop = asyncio.new_event_loop()
                thread = threading.Thread(
                    target=loop.run_forever, name="zagros-job-loop",
                    daemon=True)
                thread.start()
                _loop = loop
    return _loop


def run(coro: Coroutine[Any, Any, T]) -> T:
    """Run *coro* on the shared job loop, blocking until it finishes.

    Drop-in replacement for ``asyncio.run`` in sync scheduler jobs.
    Thread-safe: concurrent jobs share the one loop.
    """
    return asyncio.run_coroutine_threadsafe(coro, _ensure_loop()).result()
