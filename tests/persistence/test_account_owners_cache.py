"""optimize/perf P4: UserRepository.account_owners() caching.

The usage recorder asks for the full ownership map every tick. The map
is now cached on the repository and invalidated by the repository's own
mutators — these tests pin that a mutation is always visible on the very
next call and that callers cannot poison the cache.
"""
from __future__ import annotations

import tempfile
from pathlib import Path


def _factory():
    from app.persistence import create_schema, create_session_factory

    path = Path(tempfile.mkdtemp(prefix="zgowners-")) / "owners.db"
    sf = create_session_factory(f"sqlite:///{path}")
    create_schema(sf)
    return sf


def test_owners_cache_invalidation():
    from app.persistence.repositories import UserRepository

    repo = UserRepository(_factory())
    uid = repo.upsert_user(username="alice")
    assert repo.account_owners() == {}

    repo.upsert_core_account(user_id=uid, core_id="xray",
                             account_id="alice@vless", protocol="vless")
    assert repo.account_owners() == {("xray", "alice@vless"): uid}

    # second user, second account — visible immediately
    uid2 = repo.upsert_user(username="bob")
    repo.upsert_core_account(user_id=uid2, core_id="openvpn",
                             account_id="bob@ovpn", protocol="openvpn")
    owners = repo.account_owners()
    assert owners == {("xray", "alice@vless"): uid,
                      ("openvpn", "bob@ovpn"): uid2}

    # callers get a copy: mutating it must not poison the cache
    owners.clear()
    assert repo.account_owners() != {}

    repo.delete_account(user_id=uid, core_id="xray",
                        account_id="alice@vless")
    assert repo.account_owners() == {("openvpn", "bob@ovpn"): uid2}

    repo.delete_user(uid2)
    assert repo.account_owners() == {}
