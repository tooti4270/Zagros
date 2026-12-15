"""Rebecca-parity item 3: admin TOTP 2FA + scoped API keys.

End-to-end over the real admin router on an in-memory legacy DB:
enrol → login requires code → wrong code rejected (and throttled) →
recovery code works once → API key authenticates within scope →
revoked/expired key rejected → sudo enforcement gates the panel to
security settings until enrolment (no lockout, off by default).
"""
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app as _app_warm

_app_warm.app  # noqa: B018 — break import cycles like the rest of the suite

from app import admin_security  # noqa: E402
from app.db import get_db  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.models import Admin as AdminRow  # noqa: E402
from app.routers import admin as admin_router  # noqa: E402
from app.utils import jwt as jwt_utils  # noqa: E402
from app.utils.passwords import hash_password  # noqa: E402


@pytest.fixture()
def client(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False},
        poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([
            AdminRow(username="boss", is_sudo=True,
                     hashed_password=hash_password("boss-pass")),
            AdminRow(username="clerk", is_sudo=False,
                     hashed_password=hash_password("clerk-pass")),
        ])
        db.commit()

    monkeypatch.setattr(jwt_utils, "get_secret_key",
                        lambda: "test-secret-key-for-item3")
    admin_router._LOGIN_FAILURES.clear()

    app = FastAPI()
    app.include_router(admin_router.router)

    def override_db():
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as test_client:
        test_client.factory = factory
        yield test_client


def login(client, username, password, code=None):
    data = {"username": username, "password": password}
    if code is not None:
        data["totp_code"] = code
    return client.post("/api/admin/token", data=data)


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def enrol(client, username, password):
    token = login(client, username, password).json()["access_token"]
    resp = client.post("/api/admin/security/totp/enroll",
                       json={"password": password}, headers=auth(token))
    assert resp.status_code == 200, resp.text
    secret = resp.json()["secret"]
    code = admin_security._hotp(secret, int(time.time() // 30))
    resp = client.post("/api/admin/security/totp/confirm",
                       json={"code": code}, headers=auth(token))
    assert resp.status_code == 200, resp.text
    return secret, resp.json()["recovery_codes"]


def test_totp_primitives_rfc6238_vector():
    # RFC 6238 SHA-1 test secret "12345678901234567890" (base32 below),
    # T=59s → counter 1 → 287082.
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert admin_security.verify_totp(secret, "287082", now=59) == 1
    # Replay: same counter never verifies twice.
    assert admin_security.verify_totp(
        secret, "287082", now=59, last_counter=1) is None
    assert admin_security.verify_totp(secret, "000000", now=59) is None


def test_enrol_login_requires_code_wrong_rejected_recovery_works(client):
    secret, recovery = enrol(client, "clerk", "clerk-pass")
    assert len(recovery) == 8

    # No code → totp_required (password was correct).
    resp = login(client, "clerk", "clerk-pass")
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "totp_required"

    # Wrong code → rejected.
    resp = login(client, "clerk", "clerk-pass", code="000000")
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "totp_invalid"

    # Live code (next counter — enrolment consumed the current one).
    code = admin_security._hotp(secret, int(time.time() // 30) + 1)
    resp = login(client, "clerk", "clerk-pass", code=code)
    assert resp.status_code == 200, resp.text

    # Recovery code works exactly once.
    resp = login(client, "clerk", "clerk-pass", code=recovery[0])
    assert resp.status_code == 200, resp.text
    resp = login(client, "clerk", "clerk-pass", code=recovery[0])
    assert resp.status_code == 401

    # Secret at rest is encrypted, recovery codes hashed.
    with client.factory() as db:
        row = admin_security.get_totp_row(db, "clerk")
        assert secret not in row.secret_enc
        assert recovery[1].replace("-", "") not in (row.recovery_hashes or "")


def test_wrong_totp_attempts_are_rate_limited(client):
    enrol(client, "clerk", "clerk-pass")
    for _ in range(admin_router._LOGIN_MAX_FAILURES):
        assert login(client, "clerk", "clerk-pass",
                     code="000000").status_code == 401
    assert login(client, "clerk", "clerk-pass",
                 code="000000").status_code == 429


def test_api_key_scopes_expiry_and_revocation(client):
    token = login(client, "clerk", "clerk-pass").json()["access_token"]

    # Read-only key: GET works, mutation is refused, security mgmt too.
    resp = client.post("/api/admin/security/api-keys",
                       json={"name": "reader", "scopes": ["read"]},
                       headers=auth(token))
    assert resp.status_code == 200, resp.text
    read_key = resp.json()["api_key"]
    assert read_key.startswith("zgk_")
    assert client.get("/api/admin", headers=auth(read_key)).status_code == 200
    assert client.get(
        "/api/admin", headers={"X-API-Key": read_key}).status_code == 200
    assert client.post(
        "/api/admin/security/api-keys",
        json={"name": "x", "scopes": ["read"]},
        headers=auth(read_key)).status_code == 403

    # Non-sudo cannot mint a sudo-scoped key.
    resp = client.post("/api/admin/security/api-keys",
                       json={"name": "esc", "scopes": ["sudo"]},
                       headers=auth(token))
    assert resp.status_code == 403

    # Write key can mutate within the owner's (non-sudo) powers;
    # revoking it kills it immediately.
    resp = client.post("/api/admin/security/api-keys",
                       json={"name": "writer", "scopes": ["write"],
                             "expires_in_days": 30},
                       headers=auth(token))
    write_key, key_id = resp.json()["api_key"], resp.json()["id"]
    assert resp.json()["scopes"] == ["read", "write"]
    assert client.get("/api/admin", headers=auth(write_key)).status_code == 200
    assert client.delete(
        f"/api/admin/security/api-keys/{key_id}",
        headers=auth(token)).status_code == 200
    assert client.get("/api/admin", headers=auth(write_key)).status_code == 401

    # Expired key is rejected.
    resp = client.post("/api/admin/security/api-keys",
                       json={"name": "old", "scopes": ["read"],
                             "expires_in_days": 1},
                       headers=auth(token))
    old_key, old_id = resp.json()["api_key"], resp.json()["id"]
    from app.db.models import AdminApiKey
    from datetime import datetime, timedelta

    with client.factory() as db:
        row = db.get(AdminApiKey, old_id)
        row.expires_at = datetime.utcnow() - timedelta(minutes=1)
        # Plaintext is never at rest.
        assert old_key not in row.key_hash
        db.commit()
    assert client.get("/api/admin", headers=auth(old_key)).status_code == 401


def test_sudo_enforcement_off_by_default_then_gates_until_enrolled(client):
    # Default: nobody is gated.
    clerk = login(client, "clerk", "clerk-pass")
    assert clerk.json()["totp_enrollment_required"] is False
    assert client.get(
        "/api/admins",
        headers=auth(clerk.json()["access_token"])).status_code == 403  # non-sudo

    boss = login(client, "boss", "boss-pass").json()["access_token"]
    resp = client.put("/api/admin/security/admins/clerk/totp-required",
                      json={"required": True}, headers=auth(boss))
    assert resp.status_code == 200, resp.text

    # Clerk can still sign in, but only security settings are reachable.
    clerk = login(client, "clerk", "clerk-pass")
    assert clerk.status_code == 200
    assert clerk.json()["totp_enrollment_required"] is True
    token = clerk.json()["access_token"]
    assert client.get("/api/admin/security",
                      headers=auth(token)).status_code == 200
    assert client.get("/api/admin", headers=auth(token)).status_code == 200
    assert client.get("/api/admins", headers=auth(token)).status_code == 403

    # Enrolling lifts the gate.
    secret, _ = enrol(client, "clerk", "clerk-pass")
    code = admin_security._hotp(secret, int(time.time() // 30) + 1)
    token = login(client, "clerk", "clerk-pass", code=code).json()["access_token"]
    assert client.get("/api/admin/security",
                      headers=auth(token)).json()["totp"]["enabled"] is True

    # Required admin cannot disable their own 2FA.
    resp = client.post(
        "/api/admin/security/totp/disable",
        json={"password": "clerk-pass",
              "code": admin_security._hotp(secret, int(time.time() // 30) + 1)},
        headers=auth(token))
    assert resp.status_code == 403

    # Sudo reset rescues a locked-out admin.
    resp = client.post("/api/admin/security/admins/clerk/totp/reset",
                       headers=auth(boss))
    assert resp.status_code == 200
    assert login(client, "clerk", "clerk-pass").status_code == 200
