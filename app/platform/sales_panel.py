"""Sales panel tab + bridge (spec §1.5, build sections 1 + 9).

The ONLY main-panel surface for sales: a sudo-only sidebar tab backend.
The sales panel itself is a separate service with its own DB
(``app/sales_bundle/`` — synced from the canonical sales-panel source):

* same server  — enable copies the bundle into ``<data>/sales-panel/``,
  mints the bridge admin + scoped API key, writes the config and
  supervises the sales service as a separate process on its own port;
* other server — enable returns a one-command installer carrying a
  one-time 30-minute pairing token + this panel's fingerprint; the
  installer downloads the package here, pairs, and receives the bridge
  key only in the pairing response.

Disable revokes the bridge key and stops the same-server process but
keeps all sales data; re-enable re-mints a key and the same shop returns.
Section 9 adds delete-complete (spec §1.5): explicit confirmation +
final-backup acknowledgement + summary (customers / wallet liability),
then stop, revoke, and remove the sales service + data on this server.
Main-panel customers/services are never deleted. The old raw-DB backup
download is gone: full backup is passphrase-encrypted inside the sales
panel (spec §5), this tab only points there.
Nothing here touches users/services/cores beyond creating the bridge
admin and assigning it the operator-chosen services.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import PlainTextResponse, Response

from app.platform.routers import _current_admin, zagros_admin_router

STATE_KEY = "sales_panel_v1"
BRIDGE_USERNAME = "sales-bridge"
DEFAULT_PORT = 8643
PAIRING_TTL = 1800

# Explicit limited matrix (spec §1.4): never the NULL-document default.
BRIDGE_PERMISSIONS = {
    "v": 1,
    "sections": {
        "overview": "hidden", "users": "edit", "templates": "hidden",
        "subscriptions": "view", "applications": "hidden",
        "nodes": "hidden", "cores": "hidden", "routing": "hidden",
        "outbounds": "hidden", "inbounds": "hidden", "hosts": "hidden",
        "services": "view", "dns": "hidden", "certificates": "hidden",
        "monitoring": "hidden", "statistics": "hidden", "support": "hidden",
        "settings": "hidden", "advanced": "hidden",
    },
    "inbounds": None,
}


def _data_dir() -> Path:
    return Path(os.environ.get("ZAGROS_DATA_DIR") or "/var/lib/zagros")


def _sales_dir() -> Path:
    return _data_dir() / "sales-panel"


def _bundle_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "sales_bundle"


def _session_factory():
    from app.platform import services as svc

    sf = svc.platform_session_factory()
    if sf is None:
        raise HTTPException(503, "platform runtime unavailable")
    return sf


def _load_state() -> dict:
    from app.platform import settings_kv

    state = settings_kv.load(_session_factory(), STATE_KEY, {}) or {}
    return state if isinstance(state, dict) else {}


def _save_state(state: dict) -> None:
    from app.platform import settings_kv

    settings_kv.save(_session_factory(), STATE_KEY, state)


def _require_owner():
    admin = _current_admin.get()
    if admin is None or not getattr(admin, "is_sudo", False) \
            or getattr(admin, "auth_via", "jwt") == "api_key":
        raise HTTPException(403, "sales panel is owner-only")
    return admin


def _fingerprint(state: dict) -> str:
    if not state.get("identity_secret"):
        state["identity_secret"] = secrets.token_hex(32)
    digest = hashlib.sha256(state["identity_secret"].encode()).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def _public_base(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def _ensure_bridge_admin(service_ids: list[int]) -> int:
    """Create/refresh the non-sudo bridge admin + service assignment."""
    from app import admin_security
    from app.db import GetDB, crud
    from app.db.models import Admin as LegacyAdmin
    from app.platform import services as svc
    from app.utils.passwords import pwd_context

    def get_password_hash(pw: str) -> str:
        return pwd_context.hash(pw)

    with GetDB() as db:
        row = crud.get_admin(db, BRIDGE_USERNAME)
        if row is None:
            row = LegacyAdmin(
                username=BRIDGE_USERNAME,
                hashed_password=get_password_hash(secrets.token_urlsafe(32)),
                is_sudo=False,
                permissions=json.dumps(BRIDGE_PERMISSIONS),
            )
            db.add(row)
            db.commit()
            db.refresh(row)
        else:
            row.is_sudo = False
            row.permissions = json.dumps(BRIDGE_PERMISSIONS)
            db.commit()
        admin_id = int(row.id)
    sf = _session_factory()
    for service_id in service_ids:
        svc.upsert_link(sf, admin_id, int(service_id))
    # Remove assignments the operator no longer chose.
    from sqlalchemy import select

    from app.persistence.models import ServiceAdminModel

    with sf() as s:
        for link in s.execute(select(ServiceAdminModel).where(
                ServiceAdminModel.admin_id == admin_id)).scalars().all():
            if link.service_id not in service_ids:
                s.delete(link)
        s.commit()
    return admin_id


def _mint_bridge_key() -> str:
    """Revoke old bridge keys, mint a fresh scoped (read+write) one."""
    from datetime import datetime

    from app import admin_security
    from app.db import GetDB
    from app.db.models import AdminApiKey

    plaintext = admin_security.generate_api_key()
    with GetDB() as db:
        admin_security.ensure_tables(db)
        for row in db.query(AdminApiKey).filter(
                AdminApiKey.username == BRIDGE_USERNAME,
                AdminApiKey.revoked_at.is_(None)).all():
            row.revoked_at = datetime.utcnow()
        db.add(AdminApiKey(
            username=BRIDGE_USERNAME, name="sales-panel bridge",
            key_prefix=plaintext[:12],
            key_hash=admin_security.hash_api_key(plaintext),
            scopes=json.dumps(["read", "write"])))
        db.commit()
    return plaintext


def _revoke_bridge_keys() -> None:
    from datetime import datetime

    from app import admin_security
    from app.db import GetDB
    from app.db.models import AdminApiKey

    with GetDB() as db:
        admin_security.ensure_tables(db)
        for row in db.query(AdminApiKey).filter(
                AdminApiKey.username == BRIDGE_USERNAME,
                AdminApiKey.revoked_at.is_(None)).all():
            row.revoked_at = datetime.utcnow()
        db.commit()


def _port_free(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def _sales_health(port: int, tls: bool) -> dict | None:
    scheme = "https" if tls else "http"
    try:
        import ssl as _ssl

        ctx = _ssl._create_unverified_context() if tls else None
        with urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/healthz",
                                    timeout=3, context=ctx) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def _process_alive() -> int | None:
    pid_file = _sales_dir() / "sales.pid"
    try:
        pid = int(pid_file.read_text().strip())
        os.kill(pid, 0)
        # PID reuse after a container restart must not fake "running":
        # the live process has to actually be the sales service.
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        if b"sales-panel" not in cmdline and b"sales_bundle" not in cmdline:
            return None
        return pid
    except Exception:
        return None


def _stop_process(port: int | None = None) -> None:
    pid = _process_alive()
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(40):
                time.sleep(0.25)
                try:
                    os.waitpid(pid, os.WNOHANG)  # reap if it is our child
                except OSError:
                    pass
                if _process_alive() is None:
                    break
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    (_sales_dir() / "sales.pid").unlink(missing_ok=True)
    if port:
        # The old listener must be gone before a new process binds, or
        # health checks hit the dying process and clients get resets.
        for _ in range(40):
            if _port_free(port):
                break
            time.sleep(0.25)


def _start_process(state: dict) -> None:
    sales_dir = _sales_dir()
    log = open(sales_dir / "sales.log", "ab")
    proc = subprocess.Popen(
        [sys.executable, str(sales_dir / "app.py"),
         "--config", str(sales_dir / "config.json")],
        stdout=log, stderr=log, stdin=subprocess.DEVNULL,
        start_new_session=True, cwd=str(sales_dir))
    (sales_dir / "sales.pid").write_text(str(proc.pid))
    os.chmod(sales_dir / "sales.pid", 0o600)
    tls = bool(state.get("tls"))
    for _ in range(40):
        if _sales_health(int(state["port"]), tls):
            return
        if proc.poll() is not None:
            break
        time.sleep(0.5)
    tail = ""
    try:
        tail = (sales_dir / "sales.log").read_text(errors="replace")[-800:]
    except OSError:
        pass
    raise HTTPException(500, f"sales panel did not start: {tail}")


def _install_same_server(request: Request, state: dict, body: dict) -> dict:
    port = int(body.get("port") or DEFAULT_PORT)
    domain = (body.get("domain") or "").strip().lower()
    service_ids = [int(s) for s in (body.get("service_ids") or [])]
    if not (1024 <= port <= 65535):
        raise HTTPException(422, "port must be 1024-65535")
    if not service_ids:
        raise HTTPException(422, "choose at least one service for the sales panel")
    steps = []

    # resources check (spec §1.5: warn clearly when low)
    usage = shutil.disk_usage(_data_dir())
    if usage.free < 500 * 1024 * 1024:
        raise HTTPException(507, "less than 500MB free disk — free space first")
    steps.append("resources-ok")

    bundle = _bundle_dir()
    if not (bundle / "app.py").exists():
        raise HTTPException(500, "sales bundle missing from this panel build")
    sales_dir = _sales_dir()
    (sales_dir / "data").mkdir(parents=True, exist_ok=True)
    os.chmod(sales_dir, 0o700)
    for name in ("app.py", "install.sh", "README.md"):
        src = bundle / name
        if src.exists():
            shutil.copy2(src, sales_dir / name)
    steps.append("package-installed")

    _ensure_bridge_admin(service_ids)
    api_key = _mint_bridge_key()
    steps.append("bridge-created")

    # TLS: reuse this panel's cert when the sales domain matches it.
    tls_cert = tls_key = ""
    if domain:
        cert_dir = _data_dir() / "certs" / domain
        if (cert_dir / "fullchain.pem").exists() and (cert_dir / "key.pem").exists():
            tls_cert, tls_key = str(cert_dir / "fullchain.pem"), str(cert_dir / "key.pem")
            steps.append("tls-cert-reused")
        else:
            steps.append("tls-cert-missing-http")
    config = {
        "port": port, "bind": "0.0.0.0",
        "data_dir": str(sales_dir / "data"),
        "main_panel_url": _public_base(request),
        "api_key": api_key, "fingerprint": _fingerprint(state),
        "domain": domain,
        "pairing_secret": secrets.token_urlsafe(24),
    }
    if tls_cert:
        config["tls_cert"], config["tls_key"] = tls_cert, tls_key
    config_path = sales_dir / "config.json"
    config_path.write_text(json.dumps(config))
    os.chmod(config_path, 0o600)
    # Always hand the fresh key through the re-pair drop-file so a
    # disable -> re-enable cycle (old key revoked) reconnects cleanly
    # while keeping every sales record.
    repair = sales_dir / "data" / "re-pair.json"
    repair.write_text(json.dumps(
        {"main_panel_url": config["main_panel_url"], "api_key": api_key,
         "fingerprint": _fingerprint(state)}))
    os.chmod(repair, 0o600)
    steps.append("config-written")

    if _process_alive():
        _stop_process(port)
    elif not _port_free(port):
        raise HTTPException(409, f"port {port} is already in use on this server")
    state.update({"enabled": True, "mode": "same", "port": port,
                  "domain": domain, "service_ids": service_ids,
                  "tls": bool(tls_cert), "installed_at": int(time.time()),
                  "pairing": None})
    _start_process(state)
    steps.append("service-started")
    _save_state(state)
    return {"ok": True, "steps": steps, "status": _status(state)}


def _status(state: dict) -> dict:
    enabled = bool(state.get("enabled"))
    port = int(state.get("port") or DEFAULT_PORT)
    health = _sales_health(port, bool(state.get("tls"))) \
        if enabled and state.get("mode") == "same" else None
    pairing = state.get("pairing") or {}
    return {
        "enabled": enabled,
        "mode": state.get("mode"),
        "port": port,
        "domain": state.get("domain") or "",
        "email": state.get("email") or "",
        "service_ids": state.get("service_ids") or [],
        "tls": bool(state.get("tls")),
        "installed_at": state.get("installed_at"),
        "running": bool(health),
        "version": (health or {}).get("version"),
        "paired": bool((health or {}).get("paired")),
        "fingerprint": _fingerprint(state) if state else None,
        "pairing_pending": bool(pairing.get("token_hash")
                                and pairing.get("expires", 0) > time.time()),
        "data_present": (_sales_dir() / "data" / "sales.db").exists(),
        "default_port": DEFAULT_PORT,
    }


def ensure_running() -> None:
    """Boot hook: an enabled same-server sales panel survives panel
    restarts (its data + bridge key are already on disk)."""
    try:
        state = _load_state()
        if state.get("enabled") and state.get("mode") == "same" \
                and not _process_alive() \
                and (_sales_dir() / "config.json").exists():
            # refresh the installed copy from the bundle so panel updates
            # carry sales fixes; data/config are never touched here.
            for name in ("app.py", "install.sh", "README.md"):
                src = _bundle_dir() / name
                if src.exists():
                    shutil.copy2(src, _sales_dir() / name)
            _start_process(state)
    except Exception:  # noqa: BLE001 — never block panel boot
        import logging

        logging.getLogger("uvicorn.error").exception(
            "sales panel auto-start failed")


@zagros_admin_router.get("/sales-panel/status")
def sales_status():
    _require_owner()
    return _status(_load_state())


@zagros_admin_router.post("/sales-panel/enable")
def sales_enable(request: Request, body: dict):
    _require_owner()
    state = _load_state()
    mode = (body.get("mode") or "same").strip()
    if mode == "same":
        return _install_same_server(request, state, body)
    if mode != "other":
        raise HTTPException(422, "mode must be same|other")
    port = int(body.get("port") or DEFAULT_PORT)
    domain = (body.get("domain") or "").strip().lower()
    email = (body.get("email") or "").strip()
    service_ids = [int(s) for s in (body.get("service_ids") or [])]
    if not (1024 <= port <= 65535):
        raise HTTPException(422, "port must be 1024-65535")
    if not service_ids:
        raise HTTPException(422, "choose at least one service for the sales panel")
    token = secrets.token_urlsafe(32)
    if state.get("mode") == "same":
        _stop_process(int(state.get("port") or DEFAULT_PORT))  # switching homes: the same-server copy sleeps
    state.update({
        "enabled": True, "mode": "other", "port": port, "domain": domain,
        "email": email, "service_ids": service_ids, "tls": bool(domain),
        "installed_at": state.get("installed_at") or int(time.time()),
        "pairing": {
            "token_hash": hashlib.sha256(token.encode()).hexdigest(),
            "expires": int(time.time()) + PAIRING_TTL,
            "port": port, "domain": domain, "service_ids": service_ids,
        },
    })
    _save_state(state)
    base = _public_base(request)
    fingerprint = _fingerprint(state)
    command = (
        f"curl -fsSL '{base}/api/zagros/sales-panel/install.sh?token={token}'"
        f" | sudo bash -s -- --main-url {base} --token {token}"
        f" --fingerprint {fingerprint} --port {port}"
        + (f" --domain {domain}" if domain else "")
        + (f" --email {email}" if email else ""))
    return {"ok": True, "install_command": command,
            "expires_in_seconds": PAIRING_TTL, "status": _status(state)}


@zagros_admin_router.post("/sales-panel/disable")
def sales_disable():
    """Stop + revoke the bridge key; sales data stays for re-enable."""
    _require_owner()
    state = _load_state()
    if state.get("mode") == "same":
        _stop_process(int(state.get("port") or DEFAULT_PORT))
    _revoke_bridge_keys()
    state.update({"enabled": False, "pairing": None})
    _save_state(state)
    return {"ok": True, "status": _status(state)}


@zagros_admin_router.post("/sales-panel/restart")
def sales_restart(request: Request):
    _require_owner()
    state = _load_state()
    if not state.get("enabled") or state.get("mode") != "same":
        raise HTTPException(409, "sales panel is not running on this server")
    _stop_process(int(state.get("port") or DEFAULT_PORT))
    _start_process(state)
    return {"ok": True, "status": _status(state)}


@zagros_admin_router.post("/sales-panel/rotate-key")
def sales_rotate_key(request: Request):
    """Mint a fresh bridge key; the old one dies immediately. Same-server
    installs get the new key written + restarted automatically."""
    _require_owner()
    state = _load_state()
    if not state.get("enabled"):
        raise HTTPException(409, "sales panel is not enabled")
    if state.get("mode") != "same":
        raise HTTPException(
            409, "other-server install: re-run the install command to rotate")
    _ensure_bridge_admin(state.get("service_ids") or [])
    api_key = _mint_bridge_key()
    config_path = _sales_dir() / "config.json"
    config = json.loads(config_path.read_text())
    config["api_key"] = api_key
    # Force the sales side to accept the new key: clear its stored one by
    # rewriting config and letting App() re-pair only when unpaired — so
    # also drop the stored connection row via a marker the app honours:
    # simplest reliable path is a fresh config + DB connection reset file.
    (_sales_dir() / "data" / "re-pair.json").write_text(json.dumps(
        {"main_panel_url": config["main_panel_url"], "api_key": api_key,
         "fingerprint": _fingerprint(state)}))
    os.chmod(_sales_dir() / "data" / "re-pair.json", 0o600)
    config_path.write_text(json.dumps(config))
    os.chmod(config_path, 0o600)
    _stop_process(int(state.get("port") or DEFAULT_PORT))
    _start_process(state)
    return {"ok": True, "status": _status(state)}


@zagros_admin_router.get("/sales-panel/backup")
def sales_backup():
    """Section 9: no more raw unencrypted DB download (spec §5).
    Full backup is passphrase-encrypted inside the sales panel
    (DB + receipts + bot config); this endpoint only says so."""
    _require_owner()
    raise HTTPException(
        410, "بکاپ خام حذف شده؛ بکاپ کامل رمزنگاری‌شده را از صفحه "
             "«بکاپ و بازیابی» داخل خود پنل فروش بگیر.")


def _sales_summary(state: dict) -> dict:
    """What delete-complete would remove (spec §1.5: show the summary
    first — how many customers, how much wallet money). Same-server
    reads the sales DB read-only; other-server data lives elsewhere
    and is reported as unknown, never guessed."""
    summary = {
        "enabled": bool(state.get("enabled")),
        "mode": state.get("mode"),
        "data_present": (_sales_dir() / "data" / "sales.db").exists(),
        "customers": None, "wallet_liability_toman": None,
        "orders": None, "operators": None,
        "main_panel_customers_untouched": True,
    }
    db = _sales_dir() / "data" / "sales.db"
    if state.get("mode") == "same" and db.exists():
        import sqlite3

        try:
            c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            try:
                summary["customers"] = c.execute(
                    "SELECT COUNT(*) FROM customers"
                    " WHERE status<>'deleted'").fetchone()[0]
                summary["wallet_liability_toman"] = c.execute(
                    "SELECT COALESCE(SUM(wallet_balance_toman),0)"
                    " FROM customers").fetchone()[0]
                summary["orders"] = c.execute(
                    "SELECT COUNT(*) FROM orders").fetchone()[0]
                summary["operators"] = c.execute(
                    "SELECT COUNT(*) FROM operators").fetchone()[0]
            finally:
                c.close()
        except Exception:
            pass  # summary is advisory; delete still needs confirm
    return summary


@zagros_admin_router.get("/sales-panel/delete-summary")
def sales_delete_summary():
    _require_owner()
    return _sales_summary(_load_state())


@zagros_admin_router.post("/sales-panel/delete-complete")
def sales_delete_complete(body: dict):
    """Delete-complete (spec §1.5): only with the explicit typed
    confirmation and the final-backup acknowledgement. Stops the
    service, revokes the bridge key, removes the same-server sales
    directory (service + data + config). Main-panel customers and
    services stay exactly as they are; the bridge admin row remains
    (its users stay manageable) with keys revoked and service
    assignments removed. Other-server: pairing/key/state are removed
    here and the operator is told to remove the service there."""
    _require_owner()
    body = body or {}
    if str(body.get("confirm") or "").strip() not in (
            "حذف کامل", "DELETE"):
        raise HTTPException(
            422, "برای حذف کامل، عبارت «حذف کامل» را دقیق بنویس.")
    if not body.get("backup_downloaded"):
        raise HTTPException(
            422, "اول بکاپ نهایی رمزنگاری‌شده را از صفحه بکاپ پنل "
                 "فروش دانلود کن و تیکش را بزن.")
    state = _load_state()
    summary = _sales_summary(state)
    mode = state.get("mode")
    if mode == "same":
        _stop_process(int(state.get("port") or DEFAULT_PORT))
    _revoke_bridge_keys()
    # drop bridge service assignments (admin row + its main-panel
    # users remain; nothing customer-facing is deleted)
    try:
        from sqlalchemy import select

        from app.db import GetDB, crud
        from app.persistence.models import ServiceAdminModel

        with GetDB() as db:
            row = crud.get_admin(db, BRIDGE_USERNAME)
            admin_id = int(row.id) if row else None
        if admin_id:
            sf = _session_factory()
            with sf() as sess:
                for link in sess.execute(select(
                        ServiceAdminModel).where(
                        ServiceAdminModel.admin_id == admin_id)
                ).scalars().all():
                    sess.delete(link)
                sess.commit()
    except Exception:
        pass  # key revocation above is the security-critical part
    removed_dir = False
    if mode == "same" and _sales_dir().exists():
        shutil.rmtree(_sales_dir())
        removed_dir = True
    identity = state.get("identity_secret")
    _save_state({"identity_secret": identity} if identity else {})
    return {"ok": True, "deleted": True, "mode": mode,
            "summary": summary, "data_dir_removed": removed_dir,
            "other_server_note": (
                "پنل فروش روی سرور دیگر بود: کلید و جفت‌سازی این‌جا "
                "حذف شد؛ سرویس و داده روی آن سرور را خودت حذف کن."
                if mode == "other" else None),
            "status": _status(_load_state())}


# ------------------------------------------------- public pairing surface
def _pairing_state(token: str) -> dict:
    state = _load_state()
    pairing = state.get("pairing") or {}
    if not token or not pairing.get("token_hash") \
            or pairing.get("expires", 0) <= time.time() \
            or not secrets.compare_digest(
                hashlib.sha256(token.encode()).hexdigest(),
                pairing["token_hash"]):
        raise HTTPException(403, "pairing token invalid or expired — "
                                 "generate a fresh install command")
    return state


def sales_install_script(token: str = ""):
    _pairing_state(token)
    script = _bundle_dir() / "install.sh"
    if not script.exists():
        raise HTTPException(500, "installer missing from this panel build")
    return PlainTextResponse(script.read_text(),
                             media_type="text/x-shellscript")


def sales_package(token: str = ""):
    _pairing_state(token)
    bundle = _bundle_dir()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in ("app.py", "install.sh", "README.md"):
            path = bundle / name
            if path.exists():
                tar.add(path, arcname=name)
    return Response(buf.getvalue(), media_type="application/gzip")


def sales_pair(request: Request, body: dict):
    state = _pairing_state(str(body.get("token") or ""))
    pairing = state["pairing"]
    _ensure_bridge_admin(pairing.get("service_ids") or [])
    api_key = _mint_bridge_key()
    state["pairing"] = None  # one-time: burn the token
    state["paired_at"] = int(time.time())
    _save_state(state)
    return {"ok": True, "api_key": api_key,
            "main_panel_url": _public_base(request),
            "fingerprint": _fingerprint(state)}
