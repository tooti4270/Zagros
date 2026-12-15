"""Bug hunt §4 M11: the per-connection asyncio.Lock registry grew
without bound — one lock + string key per (application, device,
core, protocol) combination ever seen, for the life of the process.
The registry is now a fixed striped pool: a bounded set of locks
shared by hash of the key.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

from app.applicationapi.connection_service import (  # noqa: E402
    ApplicationConnectionService,
)


def test_lock_pool_is_bounded_and_stable():
    service = ApplicationConnectionService(None, None, None, None)
    locks = {id(service._lock_for(f"app{i}:dev{i}:xray:vless"))
             for i in range(5000)}
    assert len(locks) <= 64, f"lock pool grew to {len(locks)} distinct locks"
    assert service._lock_for("a:b:xray:vless") is service._lock_for("a:b:xray:vless")
    assert len(service._locks) <= 64
