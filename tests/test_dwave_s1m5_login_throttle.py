"""Bug hunt §1 M5: /api/admin/token had no throttling at all —
unlimited password attempts against human-chosen admin passwords
(plus a report flood per attempt). Per-username+IP failure
throttling, mirroring the client API's sliding-window shape:
10 failures inside 15 minutes locks further attempts (429) until
the window slides; a success clears the key.
"""
import pytest
from fastapi import HTTPException

import app as _app_warm

_app_warm.app  # noqa: B018

from app.routers import admin as admin_router  # noqa: E402


def setup_function():
    admin_router._LOGIN_FAILURES.clear()


def test_throttle_trips_after_max_failures():
    key_ip = "203.0.113.9"
    for i in range(admin_router._LOGIN_MAX_FAILURES):
        assert not admin_router._login_throttled("alice", key_ip, now=1000.0 + i)
        admin_router._record_login_failure("alice", key_ip, now=1000.0 + i)
    assert admin_router._login_throttled("alice", key_ip, now=1000.0 + 20)


def test_throttle_is_per_username_and_ip():
    for i in range(admin_router._LOGIN_MAX_FAILURES):
        admin_router._record_login_failure("alice", "203.0.113.9", now=1000.0 + i)
    assert not admin_router._login_throttled("alice", "198.51.100.2", now=1010.0)
    assert not admin_router._login_throttled("bob", "203.0.113.9", now=1010.0)


def test_window_slides_and_success_clears():
    for i in range(admin_router._LOGIN_MAX_FAILURES):
        admin_router._record_login_failure("alice", "203.0.113.9", now=1000.0 + i)
    later = 1000.0 + admin_router._LOGIN_WINDOW_SECONDS + 30
    assert not admin_router._login_throttled("alice", "203.0.113.9", now=later)
    admin_router._record_login_failure("alice", "203.0.113.9", now=2000.0)
    admin_router._clear_login_failures("alice", "203.0.113.9")
    assert not admin_router._login_throttled("alice", "203.0.113.9", now=2000.0)


def test_endpoint_enforces_throttle():
    source = (admin_router.__file__)
    text = open(source).read()
    start = text.index("def admin_token")
    body = text[start:text.index("\n@router.post(", start)]
    assert "_login_throttled" in body and "429" in body
    assert "_record_login_failure" in body
    assert "_clear_login_failures" in body
