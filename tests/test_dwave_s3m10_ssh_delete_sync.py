"""Bug hunt §3 M10: SSH delete_account never reconciled the
iptables accounting rules. The per-UID rules in ZG-SSH-ACCT /
ZG-SSH-MARK / ZG-SSH-ACCT-IN survived userdel; the only
acct_sync_users caller was the legacy branch of get_usage, so in
transport-authoritative mode deleted users' rules accumulated and a
recycled UID inherited them. delete_account must converge the rule
set to the surviving accounts' UIDs.
"""
from __future__ import annotations

import asyncio
import sys
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.cores.drivers.ssh import SSHTunnelDriver  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402


class FakeBackend:
    def __init__(self):
        self.users: dict[str, str] = {}
        self.synced: list[set[int]] = []
        self.forgotten: list[int] = []

    def uid_of(self, username):
        if username not in self.users:
            return None
        return 1000 + (sum(map(ord, username)) % 500)

    def user_exists(self, username): return username in self.users

    def create_user(self, username, password, shell, create_home):
        self.users[username] = password

    def set_password(self, username, password): self.users[username] = password
    def lock_user(self, username): pass
    def unlock_user(self, username): pass

    def delete_user(self, username): self.users.pop(username, None)
    def kill_sessions(self, username): return 0
    def transport_acct_forget(self, uid): self.forgotten.append(uid)
    def acct_sync_users(self, uids): self.synced.append(set(uids))


def _account(user: int, name: str) -> UserAccount:
    return UserAccount(user_id=user, username=name,
                       account_id=f"{user}.{name}", protocol="ssh",
                       settings={"password": "s3cret"})


def test_delete_account_syncs_accounting_rules_to_survivors():
    backend = FakeBackend()
    driver = SSHTunnelDriver(backend=backend)
    alice, bob = _account(1, "alice"), _account(2, "bob")

    async def main():
        await driver.create_account(alice)
        await driver.create_account(bob)
        bob_uid = backend.uid_of(driver._unix_name(bob))
        await driver.delete_account(alice.account_id)
        return bob_uid

    bob_uid = asyncio.run(main())
    assert backend.synced, "delete_account never called acct_sync_users"
    assert backend.synced[-1] == {bob_uid}, (
        f"rules must converge to the survivor's uid only, got {backend.synced[-1]}")
