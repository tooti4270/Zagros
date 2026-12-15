"""Help center + first-run tour: per-admin UI state persistence.

The tour's "don't show again" and completion are stored per admin
username (env sudoer included), never shared between admins, and the
PUT route must not be captured by PUT /admin/{username}.
"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app as _app_warm

_app_warm.app  # noqa: B018 — break import cycles like the rest of the suite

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
                        lambda: "test-secret-key-for-ui-state")
    admin_router._LOGIN_FAILURES.clear()
    app = FastAPI()
    app.include_router(admin_router.router)

    def override_db():
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as test_client:
        yield test_client


def auth(client, username, password):
    resp = client.post("/api/admin/token",
                       data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_ui_state_defaults_and_per_admin_persistence(client):
    boss = auth(client, "boss", "boss-pass")
    clerk = auth(client, "clerk", "clerk-pass")

    resp = client.get("/api/admin/ui-state", headers=boss)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"tour_dismissed": False,
                           "tour_completed": False,
                           "checklist_dismissed": False}

    resp = client.put("/api/admin/ui-state", headers=boss, json={
        "tour_dismissed": True, "tour_completed": True})
    assert resp.status_code == 200, resp.text
    assert resp.json()["tour_dismissed"] is True
    assert resp.json()["tour_completed"] is True

    # The other admin is untouched.
    resp = client.get("/api/admin/ui-state", headers=clerk)
    assert resp.json()["tour_dismissed"] is False
    assert resp.json()["tour_completed"] is False

    # Partial updates keep the rest; completion can be cleared.
    resp = client.put("/api/admin/ui-state", headers=boss,
                      json={"checklist_dismissed": True})
    assert resp.json() == {"tour_dismissed": True,
                           "tour_completed": True,
                           "checklist_dismissed": True}
    resp = client.put("/api/admin/ui-state", headers=boss,
                      json={"tour_completed": False})
    assert resp.json()["tour_completed"] is False


def test_ui_state_requires_auth(client):
    assert client.get("/api/admin/ui-state").status_code == 401
    assert client.put("/api/admin/ui-state",
                      json={"tour_dismissed": True}).status_code == 401
