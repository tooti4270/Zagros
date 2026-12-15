"""Scheduled automatic backup via the operator alert bot.

Contract under test (the operator's order): daily schedule with operator-set
time (Tehran wall-clock) + retention in Settings; delivery reuses the
alert-bot config; unconfigured bot => archive kept locally + Persian
warning (never "no backup"); integrity is really verified (manifest
SHA-256 per file) before delivery; the archive is restore-compatible
(restore preview accepts it); retention pruning runs; the scheduler
tick fires once per schedule minute even inside its grace window.

Telegram is mocked at requests.post — no real token, no network.
"""
from __future__ import annotations

import hashlib
import sqlite3
import sys
import tarfile
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.persistence.base import create_schema, create_session_factory  # noqa: E402
from app.persistence.cipher import SecretsCipher  # noqa: E402
from app.platform import alert_bot, backup_service, backup_store, restore_service  # noqa: E402

FAKE_TOKEN = "123456789:AAFakeAlertBotTokenForTests_0123456789"
TEHRAN = ZoneInfo("Asia/Tehran")


@pytest.fixture()
def panel(tmp_path):
    """A data dir + platform DB + backup store, like a real install."""
    data = tmp_path / "data"
    data.mkdir()
    (data / "certs").mkdir()
    (data / "certs" / "server.crt").write_text("CERT")
    db_url = f"sqlite:///{data / 'zagros.db'}"
    sf = create_session_factory(db_url)
    create_schema(sf)
    cipher = SecretsCipher.from_master_secret("b" * 32)
    store = backup_service.SQLBackupServiceStore(sf, cipher)
    runtime = types.SimpleNamespace(
        backup_service=store, session_factory=sf, cipher=cipher,
        database_url=db_url, version="test")
    return types.SimpleNamespace(data=data, sf=sf, cipher=cipher,
                                 store=store, runtime=runtime)


@pytest.fixture()
def telegram(monkeypatch):
    """Mock Bot API: records every call, answers ok."""
    calls = []

    class Resp:
        status_code = 200
        reason = "OK"
        text = '{"ok": true}'

        def json(self):
            return {"ok": True, "result": {"message_id": 1}}

    def fake_post(url, data=None, files=None, timeout=None):
        doc = (files or {}).get("document")
        calls.append({
            "url": url, "data": dict(data or {}),
            "document_name": doc[0] if doc else None,
            "document_bytes": doc[1].read() if doc else None,
        })
        return Resp()

    monkeypatch.setattr(backup_service.requests, "post", fake_post)
    return calls


def _enable_daily(panel, *, keep=7, **kw):
    settings = backup_service.BackupServiceSettings(
        enabled=True, schedule="daily", at_hour=3, at_minute=0, keep=keep, **kw)
    assert settings.validate() == []
    return panel.store.save(settings)


def _configure_alert_bot(panel, *, enabled=True):
    alert_bot.save_settings(
        panel.sf, panel.cipher,
        {**alert_bot.DEFAULTS, "enabled": enabled, "chat_id": "424242"},
        token=FAKE_TOKEN)


# --------------------------------------------------------------------- #
# delivery through the alert bot + integrity + restore preview
# --------------------------------------------------------------------- #
def test_scheduled_run_delivers_via_alert_bot(panel, telegram):
    _enable_daily(panel)
    _configure_alert_bot(panel)

    result = backup_service.run_once(panel.runtime)

    assert result["ok"] is True and result["delivered"] is True
    assert result["delivery_source"] == "alert_bot"
    assert result["integrity_ok"] is True
    # archive on disk, checksum matches what was recorded/sent
    path = backup_store.path_for(result["archive"], panel.data)
    assert path.is_file()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert result["sha256"] == digest
    assert backup_store.verify(path)["ok"] is True
    # exactly one sendDocument, to the alert-bot chat, with the archive
    assert len(telegram) == 1
    call = telegram[0]
    assert call["url"].endswith(f"/bot{FAKE_TOKEN}/sendDocument")
    assert call["data"]["chat_id"] == "424242"
    assert call["document_name"] == result["archive"]
    assert hashlib.sha256(call["document_bytes"]).hexdigest() == digest
    assert "پشتیبان پنل" in call["data"]["caption"]
    assert digest[:16] in call["data"]["caption"]
    # state recorded for the UI, token nowhere in it
    _settings, state = panel.store.load()
    assert state.last_status == "ok" and state.delivered is True
    assert state.delivery_source == "alert_bot"
    assert state.integrity_ok is True and state.archive_sha256 == digest
    assert FAKE_TOKEN not in str(state.to_dict())

    # restore preview accepts exactly what was delivered
    staged = restore_service.save_upload(
        path, result["archive"], data_dir=panel.data.parent / "restore")
    report = restore_service.inspect(staged, "zagros")
    assert report.ok is True and report.dry_run is True
    assert any("verified" in step for step in report.steps)
    restore_service.discard(staged)


def test_unconfigured_alert_bot_keeps_local_and_warns(panel, telegram):
    _enable_daily(panel)  # no alert bot, no legacy bot

    result = backup_service.run_once(panel.runtime)

    assert result["ok"] is True and result["delivered"] is False
    assert result["delivery_source"] == "none"
    assert "ربات هشدار پیکربندی نشده" in result["warning"]
    assert telegram == []  # nothing sent anywhere
    path = backup_store.path_for(result["archive"], panel.data)
    assert path.is_file() and backup_store.verify(path)["ok"] is True
    _settings, state = panel.store.load()
    assert state.last_status == "ok" and state.delivered is False
    assert "روی سرور نگه داشته شد" in state.last_warning


def test_disabled_alert_bot_is_not_used(panel, telegram):
    _enable_daily(panel)
    _configure_alert_bot(panel, enabled=False)
    result = backup_service.run_once(panel.runtime)
    assert result["delivered"] is False
    assert result["delivery_source"] == "none"
    assert telegram == []


def test_legacy_backup_bot_still_delivers(panel, telegram):
    """Installs that configured the old dedicated bot keep working."""
    _enable_daily(panel, chat_id="-100999", bot_token="999:legacy-token")
    result = backup_service.run_once(panel.runtime)
    assert result["delivered"] is True
    assert result["delivery_source"] == "backup_bot"
    assert telegram[0]["data"]["chat_id"] == "-100999"


def test_alert_bot_wins_over_legacy(panel, telegram):
    _enable_daily(panel, chat_id="-100999", bot_token="999:legacy-token")
    _configure_alert_bot(panel)
    result = backup_service.run_once(panel.runtime)
    assert result["delivery_source"] == "alert_bot"
    assert telegram[0]["data"]["chat_id"] == "424242"


# --------------------------------------------------------------------- #
# integrity really checks checksums
# --------------------------------------------------------------------- #
def test_verify_detects_tampered_member(panel, tmp_path):
    _enable_daily(panel)
    result = backup_service.run_once(panel.runtime)
    path = backup_store.path_for(result["archive"], panel.data)
    assert backup_store.verify(path)["ok"] is True

    # rebuild the archive with one member altered, manifest untouched
    tampered = tmp_path / "tampered.tar.gz"
    with tarfile.open(path) as src, tarfile.open(tampered, "w:gz") as dst:
        for member in src.getmembers():
            payload = src.extractfile(member).read() if member.isfile() else None
            if member.name == "manifest.meta" and payload:
                payload = payload.replace(b"kind=", b"kind=x", 1)
                member.size = len(payload)
            import io
            dst.addfile(member, io.BytesIO(payload) if payload is not None else None)
    verdict = backup_store.verify(tampered)
    assert verdict["ok"] is False
    assert any("manifest.meta" in p for p in verdict["problems"])


def test_corrupt_archive_is_never_delivered(panel, telegram, monkeypatch):
    _enable_daily(panel)
    _configure_alert_bot(panel)
    monkeypatch.setattr(
        backup_store, "verify",
        lambda path: {"ok": False, "problems": ["checksum mismatch: db/x"],
                      "archive_sha256": "0" * 64})
    result = backup_service.run_once(panel.runtime)
    assert result["ok"] is False and result["delivered"] is False
    assert result["integrity_ok"] is False
    assert telegram == []
    _settings, state = panel.store.load()
    assert state.last_status == "failed"
    assert "بررسی سلامت" in state.last_warning


# --------------------------------------------------------------------- #
# retention
# --------------------------------------------------------------------- #
def test_retention_pruning(panel, telegram):
    _enable_daily(panel, keep=2)
    _configure_alert_bot(panel)
    # three older archives already on disk
    for i in range(3):
        old = backup_store.create(
            data_dir=panel.data,
            database_url=panel.runtime.database_url)
        # age them so newest-first ordering is unambiguous
        p = backup_store.path_for(old.name, panel.data)
        import os
        stamp = p.stat().st_mtime - (10 - i) * 3600
        os.utime(p, (stamp, stamp))
    assert len(backup_store.list_artifacts(panel.data)) == 3

    result = backup_service.run_once(panel.runtime)

    remaining = backup_store.list_artifacts(panel.data)
    assert len(remaining) == 2
    assert remaining[0].name == result["archive"]  # the new one survives
    assert len(result["pruned"]) == 2


# --------------------------------------------------------------------- #
# schedule: Tehran wall-clock, tick fires once, no token needed
# --------------------------------------------------------------------- #
def test_daily_time_is_tehran_wall_clock(panel):
    settings = _enable_daily(panel)  # daily 03:00
    assert settings.timezone == "Asia/Tehran"
    # 2026-12-12 00:00 UTC = 03:30 Tehran -> next run is tomorrow 03:00
    # Tehran = 2026-12-12 23:30 UTC
    now = datetime(2026, 12, 12, 0, 0, tzinfo=timezone.utc)
    nxt = datetime.fromtimestamp(settings.next_run_at(now), timezone.utc)
    assert nxt == datetime(2026, 12, 12, 23, 30, tzinfo=timezone.utc)
    assert nxt.astimezone(TEHRAN).hour == 3


def test_legacy_payload_keeps_utc(panel):
    """A settings row saved before timezones existed meant UTC."""
    from app.platform import settings_kv
    settings_kv.save(panel.sf, backup_service.SETTINGS_KEY,
                     {"enabled": True, "schedule": "daily", "at_hour": 3})
    settings, _state = panel.store.load()
    assert settings.timezone == "UTC"


def test_scheduler_tick_fires_once_without_any_bot(panel, telegram):
    """Manual trigger of the scheduled job (the proof path): due minute
    in Tehran, no bot configured -> local archive + warning, and a
    grace-window re-tick does not create a second archive."""
    from app.jobs import backup_service as job

    # schedule = the current Tehran minute, so the tick is due now
    now_tehran = datetime.now(TEHRAN)
    panel.store.save(backup_service.BackupServiceSettings(
        enabled=True, schedule="daily",
        at_hour=now_tehran.hour, at_minute=now_tehran.minute, keep=7))

    result = job._tick(panel.runtime, now=datetime.now(timezone.utc))
    assert result is not None and result["ok"] is True
    assert result["delivered"] is False  # no bot: kept local + warned
    assert "ربات هشدار" in result["warning"]
    assert len(backup_store.list_artifacts(panel.data)) == 1

    # re-tick inside the grace window: same schedule minute, no re-fire
    again = job._tick(panel.runtime,
                      now=datetime.now(timezone.utc) + timedelta(minutes=2))
    assert again is None
    assert len(backup_store.list_artifacts(panel.data)) == 1


def test_scheduler_tick_not_due_outside_schedule(panel):
    from app.jobs import backup_service as job

    panel.store.save(backup_service.BackupServiceSettings(
        enabled=True, schedule="daily", at_hour=3, at_minute=0))
    # 12:00 Tehran is not 03:00
    noon_tehran = datetime(2026, 12, 12, 12, 0, tzinfo=TEHRAN)
    assert job._tick(panel.runtime, now=noon_tehran.astimezone(timezone.utc)) is None
    # 03:00 Tehran sharp is due; 03:04 still inside grace, same minute
    due = datetime(2026, 12, 12, 3, 0, tzinfo=TEHRAN)
    settings, _ = panel.store.load()
    assert job.due_minute(settings, due.astimezone(timezone.utc)) is not None
    late = job.due_minute(settings, (due + timedelta(minutes=4)).astimezone(timezone.utc))
    assert late is not None and late.hour == 3 and late.minute == 0


def test_enabled_without_credentials_validates():
    settings = backup_service.BackupServiceSettings(enabled=True)
    assert settings.validate() == []
    assert settings.schedule == "daily" and settings.keep == 7


def test_delivery_target_public_view_hides_token(panel):
    _enable_daily(panel)
    _configure_alert_bot(panel)
    settings, _ = panel.store.load()
    target = backup_service.resolve_delivery(panel.runtime, settings)
    assert target.source == "alert_bot" and target.configured
    assert FAKE_TOKEN not in str(target.public_dict())
    assert target.public_dict()["chat_id"] == "424242"


def test_sqlite_member_is_real_database(panel, telegram):
    _enable_daily(panel)
    result = backup_service.run_once(panel.runtime)
    path = backup_store.path_for(result["archive"], panel.data)
    payload = backup_store.read_member(path, "db/database.sqlite3")
    copy = panel.data.parent / "copy.db"
    copy.write_bytes(payload)
    con = sqlite3.connect(copy)
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    con.close()


def test_masked_token_roundtrip_keeps_real_token(panel):
    """Saving an untouched form echoes the mask — never overwrite with it."""
    panel.store.save(backup_service.BackupServiceSettings(
        enabled=True, chat_id="-100999", bot_token="999:real-legacy-token"))
    loaded, _ = panel.store.load()
    masked = loaded.public_dict()["bot_token"]
    assert "•" in masked and "real" not in masked
    panel.store.save(backup_service.BackupServiceSettings(
        enabled=True, chat_id="-100999", bot_token=masked, keep=3))
    again, _ = panel.store.load()
    assert again.bot_token == "999:real-legacy-token" and again.keep == 3


def test_core_binaries_and_restore_staging_excluded(panel):
    """Real panels keep core binaries in cores/<core>/ (not bin/): archiving
    them pushed the archive past Telegram's 50 MB limit. ELF binaries and
    restore staging are excluded; core config/state/keys are kept."""
    import io
    import tarfile as _tar

    core = panel.data / "cores" / "sing-box"
    core.mkdir(parents=True)
    (core / "sing-box").write_bytes(b"\x7fELF" + b"\x00" * 100000)
    (core / "sing-box.json").write_text("{}")
    (core / "hook.py").write_text("#!/bin/sh\necho hi\n")
    staging = panel.data / "restore" / ".staging-x"
    staging.mkdir(parents=True)
    (staging / "old-backup.tar.gz").write_bytes(b"x" * 100000)

    _enable_daily(panel)
    result = backup_service.run_once(panel.runtime)
    path = backup_store.path_for(result["archive"], panel.data)
    inner = backup_store.read_member(path, "data/panel-data.tar.gz")
    with _tar.open(fileobj=io.BytesIO(inner)) as tar:
        names = tar.getnames()
    assert not any(n.endswith("cores/sing-box/sing-box") for n in names)
    assert any(n.endswith("cores/sing-box/sing-box.json") for n in names)
    assert any(n.endswith("cores/sing-box/hook.py") for n in names)
    assert not any("restore/" in n for n in names)
    meta = backup_store.meta_of(path)
    assert "cores/sing-box/sing-box" in meta.get("excluded", "")
