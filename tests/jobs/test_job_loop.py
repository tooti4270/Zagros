"""optimize/perf P3: scheduler jobs share ONE persistent event loop.

Pins the contract the jobs rely on when they swapped ``asyncio.run()``
per tick for ``app.utils.job_loop.run``: results come back, exceptions
propagate, and every call lands on the same loop (no per-tick churn).
"""
from __future__ import annotations

import asyncio
import threading

import pytest

from app.utils import job_loop


async def _loop_id():
    return id(asyncio.get_running_loop())


async def _boom():
    raise ValueError("tick failed")


def test_run_returns_result_and_reuses_one_loop():
    first = job_loop.run(_loop_id())
    second = job_loop.run(_loop_id())
    assert first == second  # same persistent loop across ticks


def test_run_propagates_exceptions():
    with pytest.raises(ValueError, match="tick failed"):
        job_loop.run(_boom())


def test_run_is_thread_safe():
    results = []

    def worker():
        results.append(job_loop.run(_loop_id()))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(results)) == 1  # all callers shared the one loop
