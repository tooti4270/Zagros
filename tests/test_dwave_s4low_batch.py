"""Bug hunt §4 Low batch: L1, L3, L4, L5, L6, L7, L8, L9.
(L2 was closed with §1 M1 in 526e6b6.)

L1 — Notification timestamps were a class-level dt.utcnow().timestamp()
     (evaluated once at import, naive-as-local); now default_factory=
     time.time, and send_notifications uses epoch arithmetic.
L3 — Telegram get_user_info_text interpolated note/username unescaped
     into HTML-mode messages; now escape_html'd like the report handlers.
L4 — legacy_import._as_dt stripped tzinfo from aware datetimes instead
     of converting to UTC; proxy-less imports now have their own bucket.
L5 — 3x-ui import split one customer across duplicate email rows; rows
     are grouped by email before mapping to users.
L6 — Telegram bulk inbound edit had a bare except:; now logged.
L7 — platform usernames are case-insensitively unique (functional
     index on lower(username)), matching the legacy store.
L8 — platform Alembic downgrades that were silent no-ops now raise.
L9 — ssh/openvpn backends read state/cert files with un-closed
     open(...).read(); now with-blocks / a closing helper.
"""
from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401
from app import app as _fastapi_warm  # noqa: E402,F401

import pytest  # noqa: E402


# ------------------------------------------------------------------ L1
def test_notification_timestamps_are_real_epoch():
    from app.utils.notification import Notification

    before = time.time()
    notif = Notification(type=Notification.Type.user_created)
    after = time.time()
    assert before - 1 <= notif.enqueued_at <= after + 1
    assert before - 1 <= notif.send_at <= after + 1
    assert Notification.model_fields["enqueued_at"].default_factory is not None


# ------------------------------------------------------------------ L3
def test_user_info_text_escapes_note_and_username():
    import types as _t

    from app.telegram.utils.shared import get_user_info_text

    db_user = _t.SimpleNamespace(
        username='bad_name', status="active", data_limit=0,
        used_traffic=0, proxies={}, on_hold_timeout=None,
        on_hold_expire_duration=0,
        expire=None, online_at=None, sub_updated_at=None,
        created_at=datetime(2026, 1, 1),
        sub_last_user_agent='<script>x</script>',
        note='<a href="https://evil.example">click</a>',
        admin=None, subscription_url="https://panel.example/sub/abc",
        data_limit_reset_strategy="no_reset")
    text = get_user_info_text(db_user)
    assert '<a href="https://evil.example">' not in text
    assert "&lt;a href=" in text
    assert "<script>" not in text


# ------------------------------------------------------------------ L4
def test_as_dt_converts_aware_to_utc():
    from app.persistence.legacy_import import _as_dt

    aware = datetime(2026, 1, 1, 12, 0, 0,
                     tzinfo=timezone(timedelta(hours=3, minutes=30)))
    assert _as_dt(aware) == datetime(2026, 1, 1, 8, 30, 0)
    assert _as_dt("2026-01-01T12:00:00+03:30") == datetime(2026, 1, 1, 8, 30, 0)
    assert _as_dt(datetime(2026, 1, 1, 12, 0, 0)) == datetime(2026, 1, 1, 12, 0, 0)


# ------------------------------------------------------------------ L5
def test_3xui_duplicate_email_rows_become_one_user(tmp_path):
    import json
    import sqlite3

    from app.platform import restore_sources

    db = tmp_path / "x-ui.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE users (id integer PRIMARY KEY AUTOINCREMENT, username text,
                            password text, login_secret text);
        CREATE TABLE inbounds (id integer PRIMARY KEY AUTOINCREMENT, user_id integer,
            up integer, down integer, total integer, remark text, enable numeric,
            expiry_time integer, listen text, port integer, protocol text, settings text,
            stream_settings text, sniffing text, tag text);
        CREATE TABLE client_traffics (id integer PRIMARY KEY AUTOINCREMENT,
            inbound_id integer, enable numeric, email text, up integer, down integer,
            expiry_time integer, total integer, reset integer DEFAULT 0);
        """)
    con.execute(
        "INSERT INTO inbounds (id,remark,enable,listen,port,protocol,settings,"
        "stream_settings,tag) VALUES (?,?,?,?,?,?,?,?,?)",
        (1, "A", 1, "0.0.0.0", 443, "vless",
         json.dumps({"clients": [
             {"id": "cid-1", "email": "dup@example.com", "limitIp": 2}]}),
         json.dumps({"security": "none"}), "in-1"))
    con.execute(
        "INSERT INTO inbounds (id,remark,enable,listen,port,protocol,settings,"
        "stream_settings,tag) VALUES (?,?,?,?,?,?,?,?,?)",
        (2, "B", 1, "0.0.0.0", 8443, "trojan",
         json.dumps({"clients": [
             {"password": "pw-1", "email": "dup@example.com"}]}),
         json.dumps({"security": "tls"}), "in-2"))
    con.execute("INSERT INTO client_traffics (inbound_id,enable,email,up,down,expiry_time,total)"
                " VALUES (?,?,?,?,?,?,?)",
                (1, 1, "dup@example.com", 1000, 2000, 0, 0))
    con.execute("INSERT INTO users (username,password) VALUES (?,?)",
                ("boss", "nothash"))
    con.commit()
    con.close()

    snapshot, _notes = restore_sources.read_3x_ui(db)
    users = [u for u in snapshot.users if u["username"].startswith("dup")]
    assert len(users) == 1, snapshot.users
    assert users[0]["used_traffic"] == 3000  # counted ONCE, not per row
    proxies = [p for p in snapshot.proxies
               if p["user_id"] == users[0]["id"]]
    assert {p["type"] for p in proxies} == {"vless", "trojan"}


# ------------------------------------------------------------------ L6
def test_telegram_bulk_edit_has_no_bare_except():
    source = (ROOT / "app/telegram/handlers/admin.py").read_text()
    assert "\n                    except:\n" not in source
    assert "logger.exception(" in source


# ------------------------------------------------------------------ L7
def test_platform_username_case_insensitive_unique(tmp_path):
    from sqlalchemy.exc import IntegrityError

    from app.persistence import create_schema, create_session_factory
    from app.persistence.models import UserModel

    sf = create_session_factory(
        "sqlite:" + "//" + "/" + str(tmp_path / "l7.db"))
    create_schema(sf)
    with sf() as s:
        s.add(UserModel(username="Alice"))
        s.commit()
    with pytest.raises(IntegrityError):
        with sf() as s:
            s.add(UserModel(username="alice"))
            s.commit()


# ------------------------------------------------------------------ L8
def test_noop_downgrades_now_raise():
    import importlib.util

    for name in ("0002_legacy_schema", "0003_core_host_extras",
                 "0008_core_host_inbound_tag", "0013_split_ip_device_limits",
                 "0014_monitoring_statistics",
                 "0015_application_identity_foundation",
                 "0016_activation_ticket_user_binding",
                 "0017_application_config_grants",
                 "0018_application_connection_leases"):
        path = (ROOT / "app/persistence/alembic/versions" / f"{name}.py")
        spec = importlib.util.spec_from_file_location(f"rev_{name}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with pytest.raises(RuntimeError, match="downgrade unsupported"):
            module.downgrade()


# ------------------------------------------------------------------ L9
def test_no_unclosed_open_reads_in_accounting_backends():
    for rel in ("app/cores/drivers/ssh/backend.py",
                "app/cores/drivers/openvpn/backend.py"):
        source = (ROOT / rel).read_text()
        assert "open(self._sftp_state_path, encoding=\"utf-8\").read()" not in source
        assert 'open(cert_path, "rb").read()' not in source
        assert 'open(ca_path, "rb").read()' not in source
        assert 'open(paths["server.crt"], "rb").read()' not in source
