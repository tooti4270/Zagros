"""CRITICAL C2 (bug hunt §3) — SSH chpasswd record injection.

``LocalSystemSSHBackend.set_password`` fed ``f"{username}:{password}\\n"``
to ``chpasswd`` on stdin. chpasswd consumes one ``user:password`` record
per line, and the account password was never checked anywhere in the SSH
driver — so a password of ``x\\nroot:attacker-chosen`` made chpasswd set
**root's** password as a second record. PPTP (driver.py ``_validate_account``)
and OpenVPN static auth already reject CR/LF in passwords; SSH did not.

The guard now lives at both layers: the driver refuses an unsafe password
when resolving it (``_account_password``), and the backend refuses it at
the chpasswd chokepoint itself.
"""
from __future__ import annotations

import asyncio
import sys
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

import pytest  # noqa: E402

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.ssh import SSHTunnelDriver  # noqa: E402
from app.cores.drivers.ssh.backend import LocalSystemSSHBackend  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402

PAYLOAD = "x\nroot:attacker-chosen"


def _chpasswd_records(input_text: str) -> dict[str, str]:
    """Parse stdin exactly as chpasswd would: one user:password per line."""
    records = {}
    for line in input_text.splitlines():
        user, _, password = line.partition(":")
        records[user] = password
    return records


# --------------------------------------------------------------------- #
# backend chokepoint: the payload must never reach chpasswd's stdin
# --------------------------------------------------------------------- #

def _backend(monkeypatch, tmp_path) -> tuple[LocalSystemSSHBackend, list]:
    backend = LocalSystemSSHBackend({"work_dir": str(tmp_path)})
    calls: list = []
    monkeypatch.setattr(
        LocalSystemSSHBackend, "_run",
        staticmethod(lambda argv, **kw: calls.append((argv, kw)) or ""))
    return backend, calls


def test_backend_set_password_rejects_newline_payload(monkeypatch, tmp_path):
    backend, calls = _backend(monkeypatch, tmp_path)
    with pytest.raises(CoreError):
        backend.set_password("zg-victim", PAYLOAD)
    assert calls == [], "payload reached the chpasswd invocation"


def test_backend_set_password_rejects_cr_and_nul(monkeypatch, tmp_path):
    backend, calls = _backend(monkeypatch, tmp_path)
    for bad in ("a\rb", "a\0b", "a\r\nroot:pwn"):
        with pytest.raises(CoreError):
            backend.set_password("zg-victim", bad)
    assert calls == []


def test_backend_set_password_accepts_normal_password(monkeypatch, tmp_path):
    backend, calls = _backend(monkeypatch, tmp_path)
    backend.set_password("zg-victim", "s3cret:with:colons")
    assert len(calls) == 1
    argv, kw = calls[0]
    assert argv == ["chpasswd"]
    # exactly one record, for the intended user only
    assert _chpasswd_records(kw["input_text"]) == {
        "zg-victim": "s3cret:with:colons"}


# --------------------------------------------------------------------- #
# driver level: account ops must refuse before the backend is touched
# --------------------------------------------------------------------- #

class _RecordingBackend:
    """Minimal stand-in: records every provisioning call."""

    def __init__(self):
        self.users: dict[str, str] = {}

    def user_exists(self, username): return username in self.users

    def create_user(self, username, password, shell, create_home):
        self.users[username] = password

    def set_password(self, username, password):
        self.users[username] = password

    def lock_user(self, username): pass

    def unlock_user(self, username): pass

    def delete_user(self, username): self.users.pop(username, None)

    def authorize_key(self, username, key): pass

    def kill_sessions(self, username): return 0


def _account(password: str) -> UserAccount:
    return UserAccount(user_id=42, username="mallory",
                       account_id="42.mallory", protocol="ssh",
                       enabled=True, settings={"password": password})


def test_driver_create_account_rejects_payload():
    backend = _RecordingBackend()
    driver = SSHTunnelDriver(backend=backend)
    with pytest.raises(CoreError):
        asyncio.run(driver.create_account(_account(PAYLOAD)))
    assert backend.users == {}, "payload password was provisioned"


def test_driver_accepts_normal_password():
    backend = _RecordingBackend()
    driver = SSHTunnelDriver(backend=backend)
    asyncio.run(driver.create_account(_account("s3cret")))
    assert list(backend.users.values()) == ["s3cret"]
