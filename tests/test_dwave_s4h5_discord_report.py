"""Bug hunt §4 H5: Discord report posts had no timeout and ran
synchronously inside API requests (a slow webhook stalled user CRUD),
and every report failure was swallowed by `except Exception: pass` in
app/utils/report.py — nobody ever found out.
"""
import threading
import time

import pytest
import requests

import app.discord.handlers.report as discord_report
import app.utils.report as report_module


def test_discord_post_has_timeout_and_swallows_connection_error(monkeypatch):
    calls = {}

    def fake_post(url, json=None, **kwargs):
        calls.update(kwargs)
        raise requests.exceptions.ConnectionError("blackholed")

    monkeypatch.setattr(discord_report, "DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/x")
    monkeypatch.setattr(discord_report.requests, "post", fake_post)
    # Must not raise (ConnectionError used to propagate out of send_webhook).
    discord_report.send_webhooks(json_data={"content": "hi"}, admin_webhook=None)
    assert calls.get("timeout") is not None


def test_report_delivery_is_off_the_request_path(monkeypatch):
    done = threading.Event()
    caller_thread = threading.get_ident()
    seen = {}

    def slow_fake(**kwargs):
        seen["thread"] = threading.get_ident()
        time.sleep(0.6)
        done.set()

    monkeypatch.setattr(report_module, "NOTIFY_USER_CREATED", True)
    monkeypatch.setattr(report_module.telegram, "report_new_user", slow_fake)
    monkeypatch.setattr(report_module.discord, "report_new_user", lambda **kw: None)
    monkeypatch.setattr(report_module, "notify", lambda msg: None)

    user = _fake_user()
    admin = _fake_admin()
    start = time.monotonic()
    report_module.user_created(user, user_id=1, by=admin, user_admin=admin)
    elapsed = time.monotonic() - start
    assert elapsed < 0.5, "report delivery blocked the caller"
    assert done.wait(timeout=5)
    assert seen["thread"] != caller_thread


def test_report_failures_are_logged_not_swallowed(monkeypatch, caplog):
    def boom(**kwargs):
        raise RuntimeError("telegram down")

    monkeypatch.setattr(report_module, "NOTIFY_USER_DELETED", True)
    monkeypatch.setattr(report_module.telegram, "report_user_deletion", boom)
    monkeypatch.setattr(report_module.discord, "report_user_deletion", lambda **kw: None)
    monkeypatch.setattr(report_module, "notify", lambda msg: None)

    admin = _fake_admin()
    with caplog.at_level("WARNING"):
        report_module.user_deleted(username="victim", by=admin, user_admin=admin)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if any("telegram down" in r.message or (r.exc_info and "telegram down" in str(r.exc_info[1]))
                   for r in caplog.records):
                break
            time.sleep(0.05)
    assert any(
        r.levelname in ("WARNING", "ERROR", "CRITICAL")
        for r in caplog.records
    ), "the telegram failure vanished silently"


def _fake_admin():
    from app.models.admin import Admin

    return Admin(username="root", is_sudo=True)


def _fake_user():
    from app.models.user import UserResponse

    return UserResponse(
        username="user1",
        status="active",
        used_traffic=0,
        data_limit=None,
        expire=None,
        created_at="2026-01-01T00:00:00",
        subscription_url="",
        proxies={},
        inbounds={},
        links=[],
        admin=None,
    )
