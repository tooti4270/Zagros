"""Security hardening: response headers, CORS wildcard, login spraying.

Live check found the dashboard/API shipping no HSTS, nosniff,
X-Frame-Options or Referrer-Policy at all. These tests pin the
baseline (app/utils/security_headers.py, wired in app/__init__), the
CORS ``*`` refusal, and the per-IP login-spray ceiling.
"""
from app.utils.security_headers import (
    apply_security_headers, sanitize_cors_origins, security_headers)


def _applied(scheme="https", path="/dashboard/", preset=None, **kw):
    headers = dict(preset or {})
    apply_security_headers(headers, scheme, path, **kw)
    return headers


def test_https_baseline_headers():
    h = _applied()
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert h["X-Frame-Options"] == "SAMEORIGIN"
    assert h["Content-Security-Policy"] == "frame-ancestors 'self'"
    assert "camera=()" in h["Permissions-Policy"]
    assert h["Cross-Origin-Opener-Policy"] == "same-origin"
    assert h["Strict-Transport-Security"] == "max-age=31536000"
    assert "Cache-Control" not in h  # dashboard sets its own


def test_hsts_include_subdomains_opt_in_and_http_never():
    h = _applied(hsts_include_subdomains=True)
    assert h["Strict-Transport-Security"] == (
        "max-age=31536000; includeSubDomains")
    assert "Strict-Transport-Security" not in _applied(scheme="http")


def test_api_responses_no_store_by_default():
    assert _applied(path="/api/admins")["Cache-Control"] == "no-store"
    # an endpoint's explicit cache policy wins
    h = _applied(path="/api/x", preset={"Cache-Control": "private"})
    assert h["Cache-Control"] == "private"


def test_endpoint_framing_opt_out_wins_but_nosniff_forced():
    h = _applied(preset={
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "frame-ancestors 'none'",
        "X-Content-Type-Options": "text/html",
        "Referrer-Policy": "unsafe-url",
        "server": "uvicorn",
    })
    assert h["X-Frame-Options"] == "DENY"
    assert h["Content-Security-Policy"] == "frame-ancestors 'none'"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert "server" not in h


def test_cors_wildcard_refused():
    clean, dropped = sanitize_cors_origins(
        ["https://panel.example.com", "*", " https://panel.example.com "])
    assert clean == ["https://panel.example.com"]
    assert dropped is True
    assert sanitize_cors_origins([]) == ([], False)
    assert sanitize_cors_origins(None) == ([], False)


def test_security_headers_shape():
    for value, force in security_headers("https", "/api/x").values():
        assert isinstance(value, str) and isinstance(force, bool)


# --------------------------------------------------------------------- #
# Login: password spraying across usernames from one IP
# --------------------------------------------------------------------- #
def test_login_spraying_per_ip_ceiling():
    import app as _app_warm

    _app_warm.app  # noqa: B018
    from app.routers import admin as admin_router

    admin_router._LOGIN_FAILURES.clear()
    ip = "203.0.113.77"
    # 5 usernames x 10 failures = per-IP ceiling, no single pair over
    # its own cap before the last round.
    for round_no in range(admin_router._LOGIN_MAX_FAILURES):
        for user in ("a", "b", "c", "d", "e"):
            admin_router._record_login_failure(
                user, ip, now=1000.0 + round_no)
    assert admin_router._login_throttled("never-tried", ip, now=1010.0)
    # a different IP is unaffected; the window sliding frees the IP
    assert not admin_router._login_throttled(
        "never-tried", "198.51.100.3", now=1010.0)
    later = 1000.0 + admin_router._LOGIN_WINDOW_SECONDS + 60
    assert not admin_router._login_throttled("never-tried", ip, now=later)
    admin_router._LOGIN_FAILURES.clear()


# --------------------------------------------------------------------- #
# Wiring: the real panel app carries the headers (401s included)
# --------------------------------------------------------------------- #
def test_panel_app_sends_headers_on_api_401():
    from fastapi.testclient import TestClient

    import app as _app_warm

    client = TestClient(_app_warm.app, base_url="https://panel.test",
                        raise_server_exceptions=False)
    resp = client.get("/api/admins")
    assert resp.status_code == 401
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert resp.headers["x-frame-options"] == "SAMEORIGIN"
    assert resp.headers["content-security-policy"] == "frame-ancestors 'self'"
    assert resp.headers["strict-transport-security"].startswith("max-age=")
    assert resp.headers["cache-control"] == "no-store"
    assert "server" not in resp.headers


def test_panel_app_404_and_env_probe_carry_headers():
    from fastapi.testclient import TestClient

    import app as _app_warm

    client = TestClient(_app_warm.app, base_url="https://panel.test",
                        raise_server_exceptions=False)
    for path in ("/.env", "/docs", "/no-such-page-xyz"):
        resp = client.get(path)
        assert resp.status_code == 404, path
        assert resp.headers["x-content-type-options"] == "nosniff", path
        assert resp.headers["x-frame-options"] == "SAMEORIGIN", path
