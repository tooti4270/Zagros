# ruff: noqa: B008
"""Rebecca-parity operator surfaces (full-comparison batch, cores87).

Recent actions (audit log), admin-to-admin notifications, entity
notes/labels, maintenance info, routing route-test, outbound health,
geo database status/update, node bulk actions, live speeds and the
request-error log. Everything is real panel state: audit rows, KV
documents, the live routing rule set and the xray assets directory.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import secrets
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.platform.routers import get_runtime, zagros_admin_router

_NOTIF_KEY = "admin.notifications.v1"
_NOTES_KEY = "entity.notes_labels.v1"
_ERRORS_KEY = "panel.request_errors.v1"
_GEO_SOURCES = {
    "geoip.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    "geosite.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
}
_ENTITY_TYPES = {"user", "host", "node", "admin", "service", "inbound", "core"}


def _actor() -> str:
    try:
        from app.platform.routers import _current_admin
        admin = _current_admin.get()
        return str(getattr(admin, "username", "") or "admin")
    except Exception:  # noqa: BLE001
        return "admin"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------- recent actions
@zagros_admin_router.get("/activity/recent-actions")
async def recent_actions(q: str = "", actor: str = "", action: str = "",
                         limit: int = 100, offset: int = 0,
                         runtime=Depends(get_runtime)):
    """Rebecca «اقدامات اخیر»: the panel audit log, searchable."""
    from sqlalchemy import func, or_, select

    from app.persistence.models import AuditLogModel

    limit = max(1, min(limit, 500))
    offset = max(0, offset)

    def load():
        with runtime.session_factory() as s:
            stmt = select(AuditLogModel)
            count_stmt = select(func.count()).select_from(AuditLogModel)
            conds = []
            if actor:
                conds.append(AuditLogModel.actor == actor)
            if action:
                conds.append(AuditLogModel.action.like(f"%{action}%"))
            if q:
                like = f"%{q}%"
                conds.append(or_(AuditLogModel.action.like(like),
                                 AuditLogModel.target.like(like),
                                 AuditLogModel.actor.like(like)))
            for c in conds:
                stmt = stmt.where(c)
                count_stmt = count_stmt.where(c)
            total = s.execute(count_stmt).scalar_one()
            rows = s.execute(stmt.order_by(AuditLogModel.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            actions = [r[0] for r in s.execute(
                select(AuditLogModel.action).distinct()).all()]
            actors = [r[0] for r in s.execute(
                select(AuditLogModel.actor).distinct()).all()]
            return total, rows, sorted(actions), sorted(actors)

    total, rows, actions, actors = await asyncio.to_thread(load)
    return {
        "total": total, "limit": limit, "offset": offset,
        "actions": actions, "actors": actors,
        "items": [{
            "id": r.id, "at": r.at.isoformat() if r.at else None,
            "actor": r.actor, "action": r.action, "target": r.target,
            "detail": r.detail_json,
            # General snapshot rollback: rows that captured a snapshot
            # (detail.snapshot_id) can be rolled back from Operator Tools;
            # other audit rows honestly report unsupported.
            "rollback_status": "available"
            if (r.detail_json or {}).get("snapshot_id") else "unsupported",
            "snapshot_id": (r.detail_json or {}).get("snapshot_id"),
        } for r in rows],
    }


# ---------------------------------------------------------------- notifications
class NotificationBody(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    body: str = Field(default="", max_length=2000)
    recipients: list[str] = Field(default_factory=list)  # [] = all admins
    level: str = "info"


async def _load_notifs(runtime) -> list[dict]:
    return list(await runtime.kv.get_value(_NOTIF_KEY) or [])


@zagros_admin_router.get("/notifications")
async def list_notifications(runtime=Depends(get_runtime)):
    # Automatic notification rules (throttled inside, 5 min): opening the
    # inbox evaluates admin-traffic/expiry/users + node-offline rules.
    try:
        from app.platform.rebecca_gaps import evaluate_notification_rules
        await evaluate_notification_rules(runtime)
    except Exception:  # noqa: BLE001 - inbox must never break
        pass
    me = _actor()
    items = await _load_notifs(runtime)
    mine = [n for n in items
            if not n.get("recipients") or me in n["recipients"]
            or n.get("sender") == me]
    mine.sort(key=lambda n: n.get("at", ""), reverse=True)
    unread = sum(1 for n in mine if me not in (n.get("read_by") or []))
    return {"items": mine[:200], "unread": unread, "me": me}


@zagros_admin_router.post("/notifications")
async def send_notification(body: NotificationBody, runtime=Depends(get_runtime)):
    if body.level not in {"info", "warning", "critical"}:
        raise HTTPException(422, "level must be info|warning|critical")
    items = await _load_notifs(runtime)
    note = {
        "id": secrets.token_hex(8), "at": _now(), "sender": _actor(),
        "title": body.title.strip(), "body": body.body.strip(),
        "level": body.level,
        "recipients": sorted({r.strip() for r in body.recipients if r.strip()}),
        "read_by": [],
    }
    items.append(note)
    await runtime.kv.set_value(_NOTIF_KEY, items[-500:])
    return note


@zagros_admin_router.post("/notifications/{note_id}/read")
async def read_notification(note_id: str, runtime=Depends(get_runtime)):
    items = await _load_notifs(runtime)
    me = _actor()
    for n in items:
        if n.get("id") == note_id:
            read = list(n.get("read_by") or [])
            if me not in read:
                read.append(me)
            n["read_by"] = read
            await runtime.kv.set_value(_NOTIF_KEY, items)
            return {"ok": True, "id": note_id, "read_by": read}
    raise HTTPException(404, "notification not found")


@zagros_admin_router.post("/notifications/read-all")
async def read_all_notifications(runtime=Depends(get_runtime)):
    items = await _load_notifs(runtime)
    me = _actor()
    changed = 0
    for n in items:
        if not n.get("recipients") or me in n["recipients"]:
            read = list(n.get("read_by") or [])
            if me not in read:
                read.append(me)
                n["read_by"] = read
                changed += 1
    await runtime.kv.set_value(_NOTIF_KEY, items)
    return {"ok": True, "marked": changed}


# ---------------------------------------------------------------- notes & labels
class EntityNoteBody(BaseModel):
    entity_type: str
    entity_key: str = Field(min_length=1, max_length=190)
    note: str = Field(default="", max_length=4000)
    labels: list[str] = Field(default_factory=list)


@zagros_admin_router.get("/entity-notes")
async def list_entity_notes(entity_type: str = "", q: str = "",
                            runtime=Depends(get_runtime)):
    store = dict(await runtime.kv.get_value(_NOTES_KEY) or {})
    items = []
    for key, value in store.items():
        etype, _, ekey = key.partition(":")
        if entity_type and etype != entity_type:
            continue
        if q and q.lower() not in (key + " " + str(value.get("note", ""))
                                   + " ".join(value.get("labels") or [])).lower():
            continue
        items.append({"entity_type": etype, "entity_key": ekey, **value})
    items.sort(key=lambda i: i.get("updated_at", ""), reverse=True)
    all_labels = sorted({lbl for v in store.values()
                         for lbl in (v.get("labels") or [])})
    return {"items": items, "labels": all_labels,
            "entity_types": sorted(_ENTITY_TYPES)}


@zagros_admin_router.put("/entity-notes")
async def put_entity_note(body: EntityNoteBody, runtime=Depends(get_runtime)):
    if body.entity_type not in _ENTITY_TYPES:
        raise HTTPException(422, f"entity_type must be one of {sorted(_ENTITY_TYPES)}")
    store = dict(await runtime.kv.get_value(_NOTES_KEY) or {})
    key = f"{body.entity_type}:{body.entity_key.strip()}"
    labels = sorted({re.sub(r"\s+", "-", lbl.strip().lower())
                     for lbl in body.labels if lbl.strip()})[:20]
    if not body.note.strip() and not labels:
        store.pop(key, None)
        await runtime.kv.set_value(_NOTES_KEY, store)
        return {"ok": True, "deleted": True, "entity_type": body.entity_type,
                "entity_key": body.entity_key}
    entry = {"note": body.note.strip(), "labels": labels,
             "updated_by": _actor(), "updated_at": _now()}
    store[key] = entry
    await runtime.kv.set_value(_NOTES_KEY, store)
    return {"entity_type": body.entity_type,
            "entity_key": body.entity_key.strip(), **entry}


@zagros_admin_router.delete("/entity-notes/{entity_type}/{entity_key}")
async def delete_entity_note(entity_type: str, entity_key: str,
                             runtime=Depends(get_runtime)):
    store = dict(await runtime.kv.get_value(_NOTES_KEY) or {})
    removed = store.pop(f"{entity_type}:{entity_key}", None)
    await runtime.kv.set_value(_NOTES_KEY, store)
    return {"ok": True, "deleted": removed is not None}


# ---------------------------------------------------------------- maintenance
@zagros_admin_router.get("/maintenance/info")
async def maintenance_info(runtime=Depends(get_runtime)):
    import config
    from app import __version__

    db_path = None
    url = getattr(runtime, "database_url", "") or ""
    if url.startswith("sqlite:///"):
        db_path = Path(url[10:])
    disk = shutil.disk_usage(str(db_path.parent) if db_path else "/")
    cores = []
    try:
        cores = [c.get("id") if isinstance(c, dict) else str(c)
                 for c in (runtime.core_manager.list_cores()
                           if hasattr(runtime, "core_manager") else [])]
    except Exception:  # noqa: BLE001
        cores = []
    return {
        "version": __version__, "app_name": config.ZAGROS_APP_NAME,
        "python": os.sys.version.split()[0],
        "database_driver": url.split(":", 1)[0] if ":" in url else "unknown",
        "database_bytes": db_path.stat().st_size
        if db_path and db_path.exists() else None,
        "disk_total_bytes": disk.total, "disk_free_bytes": disk.free,
        "cores": cores,
        "docs_enabled": bool(getattr(config, "DOCS", False)),
        "update_note_fa": "به‌روزرسانی پنل از داخل UI انجام نمی‌شود؛ "
                          "نسخه جدید با ایمیج تازه و پشتیبان دیتابیس اعمال می‌شود "
                          "تا بازگشت همیشه ممکن باشد.",
    }


@zagros_admin_router.post("/maintenance/soft-reload")
async def maintenance_soft_reload(runtime=Depends(get_runtime)):
    """Rebecca soft-reload equivalent: refresh live status caches without
    dropping connections (no core restart)."""
    refreshed = []
    for attr in ("status_cache", "core_status_cache", "probe_cache"):
        cache = getattr(runtime, attr, None)
        if cache is not None and hasattr(cache, "clear"):
            cache.clear()
            refreshed.append(attr)
    return {"ok": True, "refreshed": refreshed,
            "note_fa": "کش وضعیت زنده تازه شد؛ هیچ هسته‌ای ری‌استارت نشد و اتصالی قطع نشد."}


# ---------------------------------------------------------------- route test
class RouteTestBody(BaseModel):
    domain: str = ""
    ip: str = ""
    port: int | None = None
    network: str = ""
    protocol: str = ""
    inbound: str = ""


def _rule_matches(rule, body: RouteTestBody) -> tuple[bool, list[str]]:
    m = rule.matcher
    why: list[str] = []
    domain = body.domain.strip().lower()
    if m.domains:
        if domain not in [d.lower() for d in m.domains]:
            return False, []
        why.append("domain")
    if m.domain_suffixes:
        if not any(domain == s.lower() or domain.endswith("." + s.lower())
                   for s in m.domain_suffixes):
            return False, []
        why.append("domain_suffix")
    if m.domain_keywords:
        if not any(k.lower() in domain for k in m.domain_keywords):
            return False, []
        why.append("domain_keyword")
    if m.domain_regexes:
        if not any(re.search(p, domain) for p in m.domain_regexes):
            return False, []
        why.append("domain_regex")
    if m.ip_cidrs:
        try:
            addr = ipaddress.ip_address(body.ip.strip())
        except ValueError:
            return False, []
        if not any(addr in ipaddress.ip_network(c, strict=False)
                   for c in m.ip_cidrs):
            return False, []
        why.append("ip_cidr")
    if m.ports:
        if body.port not in m.ports:
            return False, []
        why.append("port")
    if m.port_ranges:
        ok = False
        for spec in m.port_ranges:
            lo, _, hi = str(spec).partition("-")
            if body.port and lo.isdigit() and hi.isdigit() \
                    and int(lo) <= body.port <= int(hi):
                ok = True
        if not ok:
            return False, []
        why.append("port_range")
    if m.networks:
        if body.network.lower() not in [n.lower() for n in m.networks]:
            return False, []
        why.append("network")
    if m.protocols:
        if body.protocol.lower() not in [p.lower() for p in m.protocols]:
            return False, []
        why.append("protocol")
    if m.inbounds:
        if body.inbound not in m.inbounds:
            return False, []
        why.append("inbound")
    if m.geosites or m.geoips:
        why.append("geo (نیازمند دیتابیس geo هسته؛ در تست آفلاین قابل قطعیت نیست)")
    return True, why


@zagros_admin_router.post("/routing/route-test")
async def routing_route_test(body: RouteTestBody, runtime=Depends(get_runtime)):
    """Rebecca routeTest: which rule wins for this destination, and why."""
    from app.platform.admin_api import _load_rules

    rules = sorted(await _load_rules(runtime), key=lambda r: r.priority)
    evaluated = []
    for rule in rules:
        if not rule.enabled:
            evaluated.append({"rule": rule.name, "matched": False,
                              "reason": "disabled"})
            continue
        matched, why = _rule_matches(rule, body)
        evaluated.append({"rule": rule.name, "matched": matched,
                          "matched_fields": why,
                          "action": rule.action.value,
                          "outbound": rule.outbound})
        if matched:
            return {"matched_rule": rule.name, "action": rule.action.value,
                    "outbound": rule.outbound, "redirect_to": rule.redirect_to,
                    "matched_fields": why, "evaluated": evaluated,
                    "verdict_fa": f"قانون «{rule.name}» برنده است و ترافیک "
                                  f"به «{rule.outbound or rule.action.value}» می‌رود."}
    return {"matched_rule": None, "action": "allow", "outbound": None,
            "matched_fields": [], "evaluated": evaluated,
            "verdict_fa": "هیچ قانونی نخورد؛ ترافیک از مسیر پیش‌فرض (مستقیم) می‌رود."}


# ---------------------------------------------------------------- outbound health
@zagros_admin_router.get("/outbounds/health")
async def outbounds_health(runtime=Depends(get_runtime)):
    """Rebecca outboundHealth: TCP reachability + latency for every
    outbound with a dialable endpoint, in parallel."""
    from app.platform.admin_api import _load_outbounds

    outbounds = await _load_outbounds(runtime)

    async def probe(ob) -> dict:
        host = getattr(ob, "server", None) or getattr(ob, "address", None) \
            or (ob.settings or {}).get("server") \
            or (ob.settings or {}).get("address")
        port = getattr(ob, "port", None) or (ob.settings or {}).get("port")
        base = {"name": ob.name, "kind": ob.kind.value,
                "server": host, "port": port}
        if not host or not port:
            return {**base, "status": "not_dialable",
                    "detail_fa": "این خروجی نقطه اتصال مستقیم ندارد (مثل مستقیم/مسدود)."}
        started = time.monotonic()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(str(host), int(port)), timeout=5)
            writer.close()
            return {**base, "status": "reachable",
                    "latency_ms": round((time.monotonic() - started) * 1000, 1)}
        except Exception as exc:  # noqa: BLE001
            return {**base, "status": "unreachable",
                    "latency_ms": round((time.monotonic() - started) * 1000, 1),
                    "detail": f"{type(exc).__name__}: {exc}"}

    results = await asyncio.gather(*(probe(o) for o in outbounds))
    return {"items": results, "checked_at": _now(),
            "reachable": sum(1 for r in results if r["status"] == "reachable"),
            "total": len(results)}


# ---------------------------------------------------------------- geo databases
def _geo_dir(runtime) -> Path:
    try:
        settings = runtime.core_manager.get_settings("xray") or {}
        if settings.get("assets_path"):
            return Path(str(settings["assets_path"]))
    except Exception:  # noqa: BLE001
        pass
    return Path("/var/lib/zagros/cores/xray/assets")


@zagros_admin_router.get("/geo/status")
async def geo_status(runtime=Depends(get_runtime)):
    directory = _geo_dir(runtime)
    files = {}
    for name in _GEO_SOURCES:
        path = directory / name
        files[name] = {
            "exists": path.exists(),
            "bytes": path.stat().st_size if path.exists() else None,
            "modified_at": datetime.fromtimestamp(
                path.stat().st_mtime, timezone.utc).isoformat()
            if path.exists() else None,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()
            if path.exists() and path.stat().st_size < 64 * 1024 * 1024 else None,
        }
    return {"directory": str(directory), "files": files,
            "source": "Loyalsoldier/v2ray-rules-dat (latest release)"}


@zagros_admin_router.post("/geo/update")
async def geo_update(runtime=Depends(get_runtime)):
    """Download fresh geoip/geosite, verify non-trivial size, swap atomically."""
    import urllib.request

    def _fetch(url: str) -> bytes:
        req = urllib.request.Request(url, headers={"User-Agent": "zagros-panel"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.read()

    directory = _geo_dir(runtime)
    directory.mkdir(parents=True, exist_ok=True)
    results = {}
    for name, url in _GEO_SOURCES.items():
        try:
            data = await asyncio.to_thread(_fetch, url)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(502, f"{name}: download failed "
                                     f"({type(exc).__name__}: {exc}); kept old file") from exc
        if True:
            if len(data) < 100_000:
                raise HTTPException(502, f"{name}: downloaded file suspiciously "
                                         f"small ({len(data)} bytes); kept old file")
            tmp = directory / (name + ".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, directory / name)
            results[name] = {"bytes": len(data),
                             "sha256": hashlib.sha256(data).hexdigest()}
    return {"ok": True, "updated": results, "directory": str(directory),
            "note_fa": "دیتابیس‌های geo تازه شدند؛ برای اعمال کامل، هسته اکسری را یک بار ری‌استارت کنید."}


# ---------------------------------------------------------------- node bulk
class NodeBulkBody(BaseModel):
    node_ids: list[int] = Field(default_factory=list)
    action: str  # reconnect | sync


@zagros_admin_router.post("/nodes/bulk")
async def nodes_bulk(body: NodeBulkBody, runtime=Depends(get_runtime)):
    """Rebecca nodes/bulk: reconnect or sync many nodes in one call."""
    if body.action not in {"reconnect", "sync"}:
        raise HTTPException(422, "action must be reconnect|sync")
    from app.nodes.service import list_nodes, reconnect, sync_node

    ids = body.node_ids or [n.id for n in await list_nodes(runtime)]
    results: dict[str, Any] = {}
    for node_id in ids:
        try:
            if body.action == "reconnect":
                view = await reconnect(runtime, int(node_id))
                results[str(node_id)] = {"ok": True,
                                         "status": getattr(view, "status", None)}
            else:
                res = await sync_node(runtime, int(node_id))
                results[str(node_id)] = {
                    "ok": True,
                    "notes": list(getattr(res, "notes", []) or [])[:5]}
        except Exception as exc:  # noqa: BLE001
            results[str(node_id)] = {"ok": False,
                                     "error": f"{type(exc).__name__}: {exc}"}
    return {"action": body.action, "results": results,
            "ok_count": sum(1 for r in results.values() if r["ok"]),
            "total": len(results)}


# ---------------------------------------------------------------- live speeds + errors
@zagros_admin_router.get("/speeds")
async def live_speeds(runtime=Depends(get_runtime)):
    """Rebecca admins/inbounds speeds: current system + per-core totals
    from the live snapshot (honest source labels, no fabricated splits)."""
    snapshot = {}
    try:
        snapshot = dict(await runtime.kv.get_value("online.last_collect") or {})
    except Exception:  # noqa: BLE001
        snapshot = {}
    return {
        "collect_ts": snapshot.get("ts"),
        "online_users": len(snapshot.get("online_user_ids") or []),
        "failed_cores": snapshot.get("failed_cores") or [],
        "probed_cores": snapshot.get("probed_cores"),
        "note_fa": "سرعت لحظه‌ای سیستم در داشبورد اصلی است؛ تفکیک سرعت به‌ازای "
                   "هر ادمین/اینباند در ربکا از شمارنده‌های اکسری می‌آید و "
                   "اینجا فقط شمار آنلاین یکتا و سلامت جمع‌آوری گزارش می‌شود "
                   "تا عدد ساختگی نشان داده نشود.",
    }


@zagros_admin_router.get("/errors")
async def request_errors(limit: int = 100, runtime=Depends(get_runtime)):
    """Rebecca Errors page: recent panel request errors recorded by the
    error middleware (5xx + unhandled), newest first."""
    items = list(await runtime.kv.get_value(_ERRORS_KEY) or [])
    return {"items": list(reversed(items))[:max(1, min(limit, 500))],
            "total": len(items)}


async def record_request_error(runtime, *, method: str, path: str,
                               status: int, detail: str = "") -> None:
    try:
        items = list(await runtime.kv.get_value(_ERRORS_KEY) or [])
        items.append({"at": _now(), "method": method, "path": path,
                      "status": status, "detail": detail[:500],
                      "actor": _actor()})
        await runtime.kv.set_value(_ERRORS_KEY, items[-500:])
    except Exception:  # noqa: BLE001 - never break the request path
        pass
