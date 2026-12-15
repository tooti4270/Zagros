"""Bug hunt §1 H4 / §4 H3: a FAILED admin login forwarded the plaintext
attempted password to the Telegram and Discord report handlers, while a
successful login was masked. The attempted password must never leave the
panel: report.login masks unconditionally, whatever the caller passes.
"""
import app.utils.report as report_module


def _capture(monkeypatch):
    # Delivery is asynchronous since the §4 H5 fix (off the request
    # path), so tests poll until both channels have been called.
    import time

    seen = {}

    def fake_tg(**kwargs):
        seen["telegram"] = kwargs

    def fake_dc(**kwargs):
        seen["discord"] = kwargs

    monkeypatch.setattr(report_module, "NOTIFY_LOGIN", True)
    monkeypatch.setattr(report_module.telegram, "report_login", fake_tg)
    monkeypatch.setattr(report_module.discord, "report_login", fake_dc)

    def wait():
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if "telegram" in seen and "discord" in seen:
                return seen
            time.sleep(0.02)
        raise AssertionError(f"report_login not delivered: {seen}")

    return wait


def test_failed_login_password_never_forwarded(monkeypatch):
    wait = _capture(monkeypatch)
    report_module.login("alice", "MyRealPassword-typo", "203.0.113.7", False)
    seen = wait()
    for channel in ("telegram", "discord"):
        assert "MyRealPassword-typo" not in str(seen[channel])
        assert seen[channel]["username"] == "alice"
        assert seen[channel]["client_ip"] == "203.0.113.7"


def test_successful_login_still_reported_masked(monkeypatch):
    wait = _capture(monkeypatch)
    report_module.login("alice", "whatever", "203.0.113.7", True)
    seen = wait()
    assert "whatever" not in str(seen["telegram"])
    assert "whatever" not in str(seen["discord"])
