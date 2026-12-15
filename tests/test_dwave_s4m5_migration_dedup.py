"""Bug hunt §4 M5: the fad8b1997c3a case-insensitive-username
migration renamed EVERY row of a duplicate group to the same new
name and re-scanned in a while loop — exact-case duplicates never
converged (infinite loop; SQLite ignores VARCHAR length) and even
the surviving original was renamed, breaking its subscription
links. The migration now keeps the lowest-id row and renames only
the extras, suffixed with their row id, in a single bounded pass.

The upgrade runs in a subprocess with a timeout: pre-fix it hangs.
"""
from __future__ import annotations

import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

RUNNER = """
import importlib.util, sqlite3, sys
from sqlalchemy import create_engine
from alembic.migration import MigrationContext
from alembic.operations import Operations

db_path, migration_path = sys.argv[1], sys.argv[2]
engine = create_engine("sqlite:" + "//" + "/" + db_path)
spec = importlib.util.spec_from_file_location("mig", migration_path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
with engine.connect() as conn:
    ctx = MigrationContext.configure(conn)
    with Operations.context(ctx):
        module.upgrade()
    conn.commit()
print("done")
"""


def _build_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(34))")
    conn.execute("CREATE INDEX ix_users_username ON users (username)")
    conn.executemany(
        "INSERT INTO users (id, username) VALUES (?, ?)",
        [(1, "alice"), (2, "alice"),      # exact duplicates (the hang)
         (3, "Bob"), (4, "bob"),          # case duplicates
         (5, "carol")])
    conn.commit()
    conn.close()


def test_migration_dedup_terminates_and_keeps_lowest_id(tmp_path):
    db_path = tmp_path / "legacy.db"
    _build_db(db_path)
    runner = tmp_path / "run_migration.py"
    runner.write_text(RUNNER, encoding="utf-8")
    migration = (ROOT / "app" / "db" / "migrations" / "versions"
                 / "fad8b1997c3a_case_insensitive_username.py")
    try:
        result = subprocess.run(
            [sys.executable, str(runner), str(db_path), str(migration)],
            capture_output=True, text=True, timeout=30, cwd=str(ROOT))
    except subprocess.TimeoutExpired:
        raise AssertionError("migration did not terminate within 30s")
    assert result.returncode == 0, result.stderr[-2000:]

    conn = sqlite3.connect(db_path)
    rows = dict(conn.execute("SELECT id, username FROM users").fetchall())
    conn.close()
    assert rows[1] == "alice"          # lowest id keeps its name
    assert rows[2] == "alice_2"        # extra row: id-suffixed
    assert rows[3] == "Bob"            # case group: lowest id untouched
    assert rows[4] == "bob_4"
    assert rows[5] == "carol"
    lowered = [name.lower() for name in rows.values()]
    assert len(set(lowered)) == len(lowered)
