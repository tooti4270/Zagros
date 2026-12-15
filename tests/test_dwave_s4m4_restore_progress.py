"""Bug hunt §4 M4: a foreign restore writes TWO stores — the
platform database, then the legacy panel user list — with no shared
transaction and no progress marker. A crash between the halves left
the stores diverged with nothing recording that it happened, and the
report implied completion. Restores now keep a durable progress
marker beside the staged archive: written before the first half,
advanced after the platform half, cleared only when BOTH halves are
done — and a later run that finds a stale marker says so in its
report instead of implying a clean slate (both halves are
idempotent upserts, so the re-run converges the stores).
"""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

import pytest  # noqa: E402

from app.persistence import migration as migration_mod  # noqa: E402
from app.platform import restore_service  # noqa: E402


class _FakeMigration:
    warnings: list = []
    notes: list = []

    def as_dict(self):
        return {"users": 1}


class _FakeService:
    def __init__(self, *args):
        pass

    def migrate(self, snapshot, dry_run=False):
        return _FakeMigration()


def _panel(created=1):
    return {"created": created, "proxies_created": 1,
            "skipped_existing": 0, "proxies_restricted": 0,
            "warnings": []}


def test_interrupted_restore_is_marked_and_next_run_reports_it(
        tmp_path, monkeypatch):
    archive = tmp_path / "src.tar.gz"
    archive.write_bytes(b"fake")
    snapshot = types.SimpleNamespace(
        users=[{"username": "u1"}], hosts=[], admins=[], nodes=[],
        inbounds=[])
    monkeypatch.setattr(restore_service, "_resolve_database",
                        lambda a, s, r: archive)
    monkeypatch.setattr(restore_service, "_read_with_fallback",
                        lambda p, s, r: (snapshot, {}, "marzban"))
    monkeypatch.setattr(migration_mod, "LegacyImportService", _FakeService)

    calls = {"n": 0}

    def flaky_legacy_import(snap, factory, dry_run):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("crash between the two stores")
        return _panel()

    monkeypatch.setattr(restore_service, "_legacy_import", flaky_legacy_import)

    with pytest.raises(restore_service.RestoreError):
        restore_service.restore_foreign(
            archive, "marzban", session_factory=object(), cipher=object(),
            users_repo=object(), legacy_session_factory=object())

    marker = restore_service._read_restore_progress(archive)
    assert marker is not None, "no durable progress marker survived the crash"
    assert marker["phase"] == "platform_done", marker

    report = restore_service.restore_foreign(
        archive, "marzban", session_factory=object(), cipher=object(),
        users_repo=object(), legacy_session_factory=object())
    assert any("interrupted" in w for w in report.warnings), report.warnings
    assert restore_service._read_restore_progress(archive) is None, (
        "marker must be cleared once both stores are written")
    raw = tmp_path / ".restore-progress.json"
    assert not raw.exists() or json.loads(raw.read_text())["phase"] == "complete"
