"""Bug hunt §3 H2: sanitize_username truncated folded ids to 32
chars, so two long ids sharing a folded prefix collided into ONE unix
account (merged password + traffic). The deployed fold itself
(``1.alice`` → ``zg-1-alice``) is preserved — over the panel's minted
id space (``{user_id}.{username}.{protocol}``, usernames unique
case-insensitively) the numeric prefix keeps folded names distinct —
but truncation now carries a hash of the full id, and the driver
refuses loudly if two live account ids ever fold to one unix name.
"""
import asyncio
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "cores"))

from app.cores.drivers.ssh.sshtool import sanitize_username  # noqa: E402
from test_ssh_driver import _account, _driver  # noqa: E402

_SAFE = re.compile(r"^[a-z_][a-z0-9_\-]{0,31}$")


def test_deployed_fold_names_are_preserved():
    assert sanitize_username("1.alice") == "zg-1-alice"
    assert sanitize_username("42.Bob_Smith") == "zg-42-bob_smith"
    assert sanitize_username("zg-chain") == "zg-chain"


def test_truncation_no_longer_collides():
    a = sanitize_username("1234567." + "a" * 24 + ".first")
    b = sanitize_username("1234567." + "a" * 24 + ".secnd")
    assert a != b
    long_a = sanitize_username("a" * 64)
    long_b = sanitize_username("a" * 63 + "b")
    assert long_a != long_b
    assert len(long_a) == 32 and long_a.startswith("zg-")


def test_output_is_always_a_safe_unix_name():
    for raw in ["Alice!", "a" * 100, "UPPER CASE", "töst", "..", "a/b", "x" * 31 + "!"]:
        out = sanitize_username(raw)
        assert _SAFE.match(out), (raw, out)
        assert len(out) <= 32


def test_mapping_is_deterministic():
    raw = "1234567." + "a" * 24 + ".first"
    assert sanitize_username(raw) == sanitize_username(raw)


def test_driver_refuses_to_merge_colliding_accounts():
    driver, backend = _driver()

    async def main():
        await driver.create_account(_account(1, "alice"))
        # a foreign-shaped id that folds to the same unix name
        from app.cores import CoreError
        from app.cores.types import UserAccount

        intruder = UserAccount(
            user_id=9, username="alice", account_id="1-alice",
            protocol="ssh", enabled=True, settings={"password": "hunter2"},
        )
        with pytest.raises(CoreError):
            await driver.create_account(intruder)
        # the original account's password was NOT overwritten
        assert backend.users["zg-1-alice"] == "s3cret"

    asyncio.run(main())
