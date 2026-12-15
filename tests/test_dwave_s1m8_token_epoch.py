"""Bug hunt §1 M8: admin JWTs could be made non-expiring (the
token-lifetime override accepted 0 = "never expire") and were not
revocable per-admin — the only revocation was a password change, and
for the env-defined SUDOER even that did not apply (get_admin returns
the sudoer before any revocation check). Fix: lifetimes are bounded
(1 minute .. 30 days) at the endpoint AND at issuance; tokens carry
a per-admin epoch; get_admin rejects tokens whose epoch no longer
matches — the DB column for panel admins, a settings-KV counter for
the env sudoer.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

import jwt as pyjwt
import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgm8-"))
_DB_URL = "sqlite:" + "//" + "/" + str(_TMP / "legacy.db")
_PF_URL = "sqlite:" + "//" + "/" + str(_TMP / "platform.db")
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", _DB_URL)
os.environ.setdefault("ZAGROS_DATABASE_URL", _PF_URL)
os.environ.setdefault("ZAGROS_SECRET_KEY", "m8-test-key-0123456789abcdef")

import app as _app_warm  # noqa: E402

_app_warm.app  # noqa: B018

from app.db import GetDB, crud  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.db.models import JWT  # noqa: E402
from app.models.admin import Admin, AdminCreate  # noqa: E402
from app.utils import jwt as jwt_mod  # noqa: E402

Base.metadata.create_all(engine)

with GetDB() as _db:
    if _db.query(JWT).first() is None:
        _db.add(JWT(id=1, secret_key="cd" * 32))
        _db.commit()
    crud.create_admin(_db, AdminCreate(
        username="epochadmin", password="<redacted>", is_sudo=False))


def _decode(token: str) -> dict:
    return pyjwt.decode(token, jwt_mod.get_secret_key(), algorithms=["HS256"])


def test_zero_lifetime_still_issues_expiring_token(monkeypatch):
    monkeypatch.setattr(jwt_mod, "_effective_expire_minutes", lambda: 0)
    token = jwt_mod.create_admin_token("epochadmin", False)
    payload = _decode(token)
    assert "exp" in payload, "a 0 lifetime must never mint a non-expiring token"
    assert payload["exp"] - payload["iat"] <= 31 * 24 * 3600


def test_huge_lifetime_is_capped(monkeypatch):
    monkeypatch.setattr(jwt_mod, "_effective_expire_minutes", lambda: 10 ** 9)
    token = jwt_mod.create_admin_token("epochadmin", False)
    payload = _decode(token)
    assert payload["exp"] - payload["iat"] <= 30 * 24 * 3600 + 60


def test_token_lifetime_endpoint_rejects_zero_and_huge():
    import asyncio
    from types import SimpleNamespace

    from app.platform.admin_api import set_token_lifetime

    runtime = SimpleNamespace(session_factory=None)
    for bad in (0, -5, 43201):
        with pytest.raises(HTTPException) as err:
            asyncio.run(set_token_lifetime(
                {"expire_minutes": bad}, None, runtime=runtime))
        assert err.value.status_code == 422, (bad, err.value.status_code)


def test_epoch_bump_revokes_existing_tokens():
    token1 = jwt_mod.create_admin_token("epochadmin", False)
    with GetDB() as db:
        assert Admin.get_admin(token1, db) is not None
        crud.bump_admin_token_epoch(db, crud.get_admin(db, "epochadmin"))
        assert Admin.get_admin(token1, db) is None  # revoked by the bump
    token2 = jwt_mod.create_admin_token("epochadmin", False)
    with GetDB() as db:
        assert Admin.get_admin(token2, db) is not None


def test_sudoer_epoch_revokes_too(monkeypatch):
    state = {"epoch": 0}
    monkeypatch.setattr(jwt_mod, "sudoer_token_epoch", lambda: state["epoch"])
    import app.models.admin as admin_model

    monkeypatch.setattr(admin_model, "SUDOERS", {"boss": "irrelevant"})
    token1 = jwt_mod.create_admin_token("boss", True)
    with GetDB() as db:
        assert Admin.get_admin(token1, db) is not None
        state["epoch"] = 1  # the bump (KV counter in production)
        assert Admin.get_admin(token1, db) is None
    token2 = jwt_mod.create_admin_token("boss", True)
    with GetDB() as db:
        assert Admin.get_admin(token2, db) is not None
