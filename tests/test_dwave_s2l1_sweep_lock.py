"""Bug hunt §2 L1: the connection-lease sweep called the usage
recorder's record_once directly, bypassing the _pass_lock that
serializes the scheduler tick and the shutdown flush. Two passes
could interleave driver reads and baseline writes. The sweep now
goes through record_once_locked, which takes the same lock.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

from app.platform import usage_recorder  # noqa: E402


def test_record_once_locked_waits_for_the_pass_lock(monkeypatch):
    entered: list[bool] = []

    async def fake_record_once(runtime):
        entered.append(True)
        return 0

    monkeypatch.setattr(usage_recorder, "record_once", fake_record_once)

    async def scenario():
        usage_recorder._pass_lock.acquire()
        try:
            task = asyncio.create_task(usage_recorder.record_once_locked(object()))
            await asyncio.sleep(0.2)
            assert entered == [], "pass ran while the recorder lock was held"
        finally:
            usage_recorder._pass_lock.release()
        assert await task == 0
        assert entered == [True]

    asyncio.run(scenario())


def test_sweep_uses_the_locked_entry_point():
    source = (ROOT / "app/applicationapi/connection_service.py").read_text()
    assert "record_once_locked" in source
    assert "await record_once(self.runtime)" not in source
