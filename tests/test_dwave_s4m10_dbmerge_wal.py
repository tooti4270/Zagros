"""Bug hunt §4 M10: dbmerge's remove_legacy_source renamed the
legacy SQLite file and DELETED its -wal/-shm sidecars while the
source engine was still open. With WAL mode + an uncheckpointed
tail, the "byte-identical rollback copy" silently lost the most
recent committed writes. The source is now checkpointed
(wal_checkpoint TRUNCATE) and closed before the rename, and any
remaining sidecars are renamed ALONGSIDE the copy, never deleted.
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

from app.dbmerge import remove_legacy_source  # noqa: E402


def test_rollback_copy_keeps_wal_tail(tmp_path):
    path = tmp_path / "legacy.db"
    url = "sqlite:" + "//" + "/" + str(path)
    keeper = sqlite3.connect(path)
    keeper.execute("PRAGMA journal_mode=WAL")
    keeper.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    keeper.execute("INSERT INTO users VALUES (1, 'tail-row')")
    keeper.commit()
    wal = Path(str(path) + "-wal")
    assert wal.exists() and wal.stat().st_size > 0, "fixture must hold a WAL tail"

    outcome = remove_legacy_source(url)
    keeper.close()

    merged = Path(str(path) + ".merged")
    assert merged.exists(), outcome
    check = sqlite3.connect(merged)
    rows = check.execute("SELECT name FROM users").fetchall()
    check.close()
    assert rows == [("tail-row",)], (
        f"rollback copy lost the WAL tail: {rows}")
