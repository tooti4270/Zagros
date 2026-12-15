"""Bug hunt §2 M6 + M7 (node job bookkeeping):

M6: node_reconnect's post-reconnect reconcile cooldown stored
``now`` instead of ``now + _RECONCILE_COOLDOWN`` — the guard
``now < _reconciled_at`` was therefore never true on later calls and
a flapping node re-ran the full sync on every reconnect transition.

M7: node_bandwidth_sync advanced ``_last_digest`` BEFORE running the
sync; a failed push was then treated as already-delivered and never
retried until the payload changed or the periodic force fired.
"""
import time

from app.jobs import node_bandwidth_sync, node_reconnect


def test_reconcile_cooldown_actually_cools_down(monkeypatch):
    node_reconnect._reconciled_at.clear()
    calls = []
    monkeypatch.setattr(node_reconnect, "sync_node",
                        lambda runtime, node_id: calls.append(node_id))
    monkeypatch.setattr(node_reconnect.job_loop, "run",
                        lambda coro: calls.append("ran"))

    class FakeThread:
        def __init__(self, target=None, name=None, **_kwargs):
            self._target = target

        def start(self):
            self._target()

    monkeypatch.setattr(node_reconnect.threading, "Thread", FakeThread)

    node_reconnect._reconcile_node(object(), 7, "node-7")
    first = len(calls)
    assert first > 0
    # second transition inside the cooldown window: no new sync
    node_reconnect._reconcile_node(object(), 7, "node-7")
    assert len(calls) == first
    # the stored deadline is in the future by ~the cooldown
    deadline = node_reconnect._reconciled_at[7]
    assert deadline > time.monotonic() + node_reconnect._RECONCILE_COOLDOWN - 60


def test_bandwidth_digest_not_advanced_on_failed_sync(monkeypatch):
    import asyncio

    node_bandwidth_sync._last_digest = None
    node_bandwidth_sync._cycles = 0
    monkeypatch.setattr(node_bandwidth_sync, "bandwidth_limits_payload",
                        lambda runtime: {"limits": {"n1": 5}})

    async def failing_sync(runtime):
        return {"pushed": [], "errors": ["node n1 unreachable"]}

    monkeypatch.setattr(node_bandwidth_sync, "sync_bandwidth_limits", failing_sync)
    asyncio.run(node_bandwidth_sync._tick(object()))
    assert node_bandwidth_sync._last_digest is None  # retry next tick

    async def ok_sync(runtime):
        return {"pushed": ["n1"], "errors": []}

    monkeypatch.setattr(node_bandwidth_sync, "sync_bandwidth_limits", ok_sync)
    asyncio.run(node_bandwidth_sync._tick(object()))
    assert node_bandwidth_sync._last_digest is not None
