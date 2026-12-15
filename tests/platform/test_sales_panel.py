"""Sales panel tab + bridge (spec §1.5, section 1).

Pins: owner-only handlers, explicit limited bridge matrix (never the
NULL-document default), pairing token one-time/expiry, route mapping
(fail-closed guard), and bundle == canonical sales-panel source.
"""
from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from app import admin_permissions as perms  # noqa: E402
from app.platform import sales_panel  # noqa: E402
from app.platform.routers import _current_admin  # noqa: E402


def _as(admin):
    _current_admin.set(admin)


def test_bridge_matrix_is_explicit_and_limited():
    doc = sales_panel.BRIDGE_PERMISSIONS
    assert set(doc["sections"]) == set(perms.SECTIONS)
    assert doc["sections"]["users"] == "edit"
    assert doc["sections"]["services"] == "view"
    for section in ("settings", "cores", "nodes", "inbounds", "advanced",
                    "certificates", "routing", "outbounds"):
        assert doc["sections"][section] == "hidden", section
        assert not perms.allows(doc, section, "view")


def test_sales_routes_classify_fail_closed():
    for method, path in (("GET", "/api/zagros/sales-panel/status"),
                         ("POST", "/api/zagros/sales-panel/enable"),
                         ("POST", "/api/zagros/sales-panel/disable")):
        section, need = perms.classify_request(path, method)
        assert section == "settings" and need in ("view", "edit")


def test_owner_only():
    _as(SimpleNamespace(is_sudo=False, auth_via="jwt", username="rep"))
    with pytest.raises(HTTPException) as e:
        sales_panel._require_owner()
    assert e.value.status_code == 403
    # an API key with sudo scope is still not the owner session
    _as(SimpleNamespace(is_sudo=True, auth_via="api_key", username="owner"))
    with pytest.raises(HTTPException):
        sales_panel._require_owner()
    _as(SimpleNamespace(is_sudo=True, auth_via="jwt", username="owner"))
    assert sales_panel._require_owner().username == "owner"


def test_pairing_token_checks(monkeypatch):
    token = "pair-token-123"
    state = {"pairing": {
        "token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "expires": int(time.time()) + 600, "service_ids": [1]}}
    monkeypatch.setattr(sales_panel, "_load_state", lambda: state)
    assert sales_panel._pairing_state(token) is state
    with pytest.raises(HTTPException):
        sales_panel._pairing_state("wrong")
    state["pairing"]["expires"] = int(time.time()) - 1
    with pytest.raises(HTTPException):
        sales_panel._pairing_state(token)


def test_bundle_matches_canonical_source():
    canonical = ROOT.parent / "sales-panel"
    bundle = ROOT / "app" / "sales_bundle"
    if not canonical.exists():
        pytest.skip("canonical sales-panel dir not beside repo")
    for name in ("app.py", "install.sh", "README.md"):
        assert (bundle / name).read_bytes() == (canonical / name).read_bytes(), \
            f"{name} drifted — run sales-panel/scripts/sync-to-main-panel.sh"


def test_no_personal_data_in_sales_sources():
    banned = ("personal-domain", "203.0.113.", "personal-domain")
    for path in (ROOT / "app" / "sales_bundle" / "app.py",
                 ROOT / "app" / "sales_bundle" / "install.sh",
                 ROOT / "app" / "platform" / "sales_panel.py"):
        text = path.read_text()
        for needle in banned:
            assert needle not in text, f"{needle} in {path}"


def test_section9_delete_routes_classify_and_raw_backup_gone():
    for method, path in (
            ("GET", "/api/zagros/sales-panel/delete-summary"),
            ("POST", "/api/zagros/sales-panel/delete-complete"),
            ("GET", "/api/zagros/sales-panel/backup")):
        section, need = perms.classify_request(path, method)
        assert section == "settings" and need in ("view", "edit")
    _as(SimpleNamespace(is_sudo=True, auth_via="jwt", username="owner"))
    with pytest.raises(HTTPException) as e:
        sales_panel.sales_backup()
    assert e.value.status_code == 410
    _as(SimpleNamespace(is_sudo=False, auth_via="jwt", username="rep"))
    with pytest.raises(HTTPException) as e:
        sales_panel.sales_delete_summary()
    assert e.value.status_code == 403
    with pytest.raises(HTTPException) as e:
        sales_panel.sales_delete_complete(
            {"confirm": "حذف کامل", "backup_downloaded": True})
    assert e.value.status_code == 403


def test_section9_delete_complete_guards_and_same_server(
        monkeypatch, tmp_path):
    import sqlite3

    _as(SimpleNamespace(is_sudo=True, auth_via="jwt", username="owner"))
    sales_dir = tmp_path / "sales-panel"
    (sales_dir / "data").mkdir(parents=True)
    db = sqlite3.connect(sales_dir / "data" / "sales.db")
    db.executescript(
        "CREATE TABLE customers(status TEXT, wallet_balance_toman INT);"
        "CREATE TABLE orders(id INT);"
        "CREATE TABLE operators(id INT);"
        "INSERT INTO customers VALUES('active', 50000),"
        "('deleted', 0);"
        "INSERT INTO orders VALUES(1),(2);"
        "INSERT INTO operators VALUES(1);")
    db.commit()
    db.close()
    state = {"enabled": True, "mode": "same", "port": 8643,
             "identity_secret": "keep-me"}
    saved = {}
    calls = []
    monkeypatch.setattr(sales_panel, "_sales_dir", lambda: sales_dir)
    monkeypatch.setattr(sales_panel, "_load_state", lambda: dict(state))
    monkeypatch.setattr(
        sales_panel, "_save_state",
        lambda s: saved.update(state=s))
    monkeypatch.setattr(sales_panel, "_stop_process",
                        lambda port=None: calls.append(("stop", port)))
    monkeypatch.setattr(sales_panel, "_revoke_bridge_keys",
                        lambda: calls.append(("revoke",)))
    # typed confirmation + final-backup acknowledgement are mandatory
    for body in ({}, {"confirm": "حذف کامل"},
                  {"backup_downloaded": True},
                  {"confirm": "delete", "backup_downloaded": True}):
        with pytest.raises(HTTPException) as e:
            sales_panel.sales_delete_complete(body)
        assert e.value.status_code == 422
    assert sales_dir.exists() and not calls
    summary = sales_panel.sales_delete_summary()
    assert summary["customers"] == 1
    assert summary["wallet_liability_toman"] == 50000
    assert summary["orders"] == 2 and summary["operators"] == 1
    assert summary["main_panel_customers_untouched"] is True
    result = sales_panel.sales_delete_complete(
        {"confirm": "حذف کامل", "backup_downloaded": True})
    assert result["deleted"] is True
    assert result["data_dir_removed"] is True
    assert result["summary"]["customers"] == 1
    assert not sales_dir.exists()
    assert calls == [("stop", 8643), ("revoke",)]
    assert saved["state"] == {"identity_secret": "keep-me"}


def test_section9_delete_complete_other_server_note(
        monkeypatch, tmp_path):
    _as(SimpleNamespace(is_sudo=True, auth_via="jwt", username="owner"))
    state = {"enabled": True, "mode": "other", "port": 8643}
    saved = {}
    calls = []
    monkeypatch.setattr(sales_panel, "_sales_dir",
                        lambda: tmp_path / "sales-panel")
    monkeypatch.setattr(sales_panel, "_load_state", lambda: dict(state))
    monkeypatch.setattr(sales_panel, "_save_state",
                        lambda s: saved.update(state=s))
    monkeypatch.setattr(sales_panel, "_stop_process",
                        lambda port=None: calls.append(("stop", port)))
    monkeypatch.setattr(sales_panel, "_revoke_bridge_keys",
                        lambda: calls.append(("revoke",)))
    summary = sales_panel.sales_delete_summary()
    assert summary["customers"] is None  # unknown, never guessed
    result = sales_panel.sales_delete_complete(
        {"confirm": "DELETE", "backup_downloaded": True})
    assert result["deleted"] is True
    assert result["data_dir_removed"] is False
    assert "سرور دیگر" in result["other_server_note"]
    assert calls == [("revoke",)]
    assert saved["state"] == {}
