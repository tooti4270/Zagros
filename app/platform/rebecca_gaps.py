# ruff: noqa: B008
"""Rebecca remaining-gaps batch (post cores87): the big operator tools.

HAProxy SNI routing, external-app hosting, outbound helpers
(Nord/Mullvad/Windscribe/Psiphon/Tor + WARP auto-register), outbound
subscriptions, Access Insights, automatic notification rules, per-admin
subscription domain, node cert issuance / reboot / usage reset, general
snapshot rollback, sponsor banners, seasonal overlay settings, in-dashboard
API docs data, advanced (searchmatch) search, and real per-admin /
per-inbound speed breakdowns.

Honesty rules (same as the rest of the panel): every surface is backed by
real state or a real process; where an external account/binary/agent
capability is genuinely required and absent, the endpoint says so with the
exact reason instead of pretending.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from app.platform.routers import get_runtime, zagros_admin_router

_SNAP_KEY = "rollback.snapshots.v1"
_SPONSOR_KEY = "sponsor.items.v1"
_SEASONAL_KEY = "ui.seasonal_overlay.v1"
_ADMIN_DOMAIN_KEY = "subscription.admin_domains.v1"
_NOTIF_RULES_KEY = "notifications.rules.v1"
_NOTIF_RULES_STATE_KEY = "notifications.rules_state.v1"
_OUTSUB_KEY = "outbounds.subscriptions.v1"
_HAPROXY_KEY = "haproxy.config.v1"
_EXTAPPS_KEY = "external_apps.registry.v1"
_SPEED_SAMPLE_KEY = "speeds.inbound_sample.v1"
_NOTIF_KEY = "admin.notifications.v1"


def _actor() -> str:
    try:
        from app.platform.routers import _current_admin
        admin = _current_admin.get()
        return str(getattr(admin, "username", "") or "admin")
    except Exception:  # noqa: BLE001
        return "admin"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _data_dir() -> Path:
    from app.platform.acme import default_data_dir
    return Path(default_data_dir())


def _audit(runtime, action: str, target: str, detail: dict | None = None) -> None:
    try:
        from app.persistence.models import AuditLogModel
        with runtime.session_factory() as s:
            s.add(AuditLogModel(actor=_actor(), action=action, target=target,
                                detail_json=detail or {}))
            s.commit()
    except Exception:  # noqa: BLE001 - audit must never break the action
        pass


async def _kv_list(runtime, key: str) -> list:
    return list(await runtime.kv.get_value(key) or [])


async def _kv_dict(runtime, key: str) -> dict:
    return dict(await runtime.kv.get_value(key) or {})


def _http_json(url: str, *, method: str = "GET", payload: Any = None,
               headers: dict | None = None, timeout: int = 30,
               form: dict | None = None) -> Any:
    data = None
    hdrs = {"User-Agent": "zagros-panel", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif payload is not None:
        data = json.dumps(payload).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        return {"raw": raw.decode("utf-8", "replace")[:2000]}


# ---------------------------------------------------------------- snapshots
# General rollback (Rebecca recent-action rollback): before a managed
# document changes we snapshot its previous value; rollback restores it.
# Documents are KV-backed config sets — the same store the panel itself
# reads — so a restore is a real state change, not a cosmetic flag.
_SNAPSHOT_DOCS = {
    "outbounds": "admin.outbounds.v1",
    "routing_rules": None,  # resolved lazily (RULES_KV_KEY)
    "haproxy": _HAPROXY_KEY,
    "sponsor": _SPONSOR_KEY,
    "notification_rules": _NOTIF_RULES_KEY,
    "admin_domains": _ADMIN_DOMAIN_KEY,
    "external_apps": _EXTAPPS_KEY,
    "entity_notes": "entity.notes_labels.v1",
    "outbound_subscriptions": _OUTSUB_KEY,
}


def _doc_key(kind: str) -> str:
    if kind == "routing_rules":
        from app.cores.routing import RULES_KV_KEY
        return RULES_KV_KEY
    key = _SNAPSHOT_DOCS.get(kind)
    if not key:
        raise HTTPException(422, f"unknown snapshot document: {kind}")
    return key


async def capture_snapshot(runtime, kind: str, label: str = "") -> dict:
    """Snapshot the current value of a managed document (pre-change)."""
    key = _doc_key(kind)
    value = await runtime.kv.get_value(key)
    snaps = await _kv_list(runtime, _SNAP_KEY)
    snap = {
        "id": secrets.token_hex(8), "kind": kind, "label": label or kind,
        "at": _now(), "actor": _actor(), "status": "available",
        "value": value,
        "sha256": hashlib.sha256(
            json.dumps(value, sort_keys=True, default=str).encode()
        ).hexdigest(),
    }
    snaps.append(snap)
    await runtime.kv.set_value(_SNAP_KEY, snaps[-200:])
    _audit(runtime, "snapshot.capture", kind,
           {"snapshot_id": snap["id"], "label": snap["label"]})
    return {k: v for k, v in snap.items() if k != "value"}


@zagros_admin_router.get("/rollback/snapshots")
async def list_snapshots(runtime=Depends(get_runtime)):
    snaps = await _kv_list(runtime, _SNAP_KEY)
    return {"items": [{k: v for k, v in s.items() if k != "value"}
                      for s in reversed(snaps)],
            "documents": sorted(_SNAPSHOT_DOCS)}


class SnapshotBody(BaseModel):
    kind: str
    label: str = ""


@zagros_admin_router.post("/rollback/snapshots")
async def create_snapshot(body: SnapshotBody, runtime=Depends(get_runtime)):
    return await capture_snapshot(runtime, body.kind, body.label)


@zagros_admin_router.post("/rollback/{snapshot_id}")
async def rollback_snapshot(snapshot_id: str, runtime=Depends(get_runtime)):
    snaps = await _kv_list(runtime, _SNAP_KEY)
    for snap in snaps:
        if snap.get("id") == snapshot_id:
            if snap.get("status") != "available":
                raise HTTPException(409, f"snapshot already {snap.get('status')}")
            kind = snap["kind"]
            # Safety: snapshot the state we are about to overwrite, so the
            # rollback itself is rollback-able.
            await capture_snapshot(runtime, kind,
                                   f"pre-rollback of {snapshot_id}")
            snaps = await _kv_list(runtime, _SNAP_KEY)
            await runtime.kv.set_value(_doc_key(kind), snap.get("value"))
            for s in snaps:
                if s.get("id") == snapshot_id:
                    s["status"] = "undone"
                    s["undone_at"] = _now()
                    s["undone_by"] = _actor()
            await runtime.kv.set_value(_SNAP_KEY, snaps)
            _audit(runtime, "snapshot.rollback", kind,
                   {"snapshot_id": snapshot_id})
            # Outbounds/routing restores must re-sync in-memory registries.
            if kind == "outbounds":
                try:
                    from app.platform.admin_api import _load_outbounds, _sync_manager
                    _sync_manager(runtime.outbound_manager,
                                  await _load_outbounds(runtime))
                except Exception:  # noqa: BLE001
                    pass
            return {"ok": True, "kind": kind, "snapshot_id": snapshot_id,
                    "note_fa": "وضعیت قبلی برگشت؛ برای اعمال روی هسته‌ها، "
                               "استقرار (deploy) خروجی/مسیریابی را دوباره بزنید."}
    raise HTTPException(404, "snapshot not found")


# ---------------------------------------------------------------- sponsor
# the operator's sponsor model: only the operator adds ads; each banner may carry a
# daily Tehran-time window. Rebecca parity: rotating header/sidebar banners
# + optional manifest import.
class SponsorBody(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    image_url: str = ""
    link_url: str = ""
    placement: str = "header"  # header | sidebar
    window_start: str = ""     # HH:MM Tehran, empty = always
    window_end: str = ""
    weight: int = 1
    enabled: bool = True


def _tehran_now() -> datetime:
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(ZoneInfo("Asia/Tehran"))
    except Exception:  # noqa: BLE001
        return datetime.now(timezone.utc) + timedelta(hours=3, minutes=30)


def _in_window(item: dict, now: datetime | None = None) -> bool:
    start, end = item.get("window_start") or "", item.get("window_end") or ""
    if not start or not end:
        return True
    now = now or _tehran_now()
    cur = now.hour * 60 + now.minute

    def mins(v: str) -> int:
        h, _, m = v.partition(":")
        return int(h) * 60 + int(m or 0)
    s, e = mins(start), mins(end)
    return s <= cur < e if s <= e else (cur >= s or cur < e)


@zagros_admin_router.get("/sponsor")
async def sponsor_list(runtime=Depends(get_runtime)):
    items = await _kv_list(runtime, _SPONSOR_KEY)
    return {"items": items,
            "active": [i for i in items if i.get("enabled") and _in_window(i)],
            "tehran_time": _tehran_now().strftime("%H:%M")}


@zagros_admin_router.post("/sponsor")
async def sponsor_create(body: SponsorBody, runtime=Depends(get_runtime)):
    if body.placement not in {"header", "sidebar"}:
        raise HTTPException(422, "placement must be header|sidebar")
    for v in (body.window_start, body.window_end):
        if v and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v):
            raise HTTPException(422, "window must be HH:MM (Tehran)")
    await capture_snapshot(runtime, "sponsor", "before sponsor create")
    items = await _kv_list(runtime, _SPONSOR_KEY)
    item = {"id": secrets.token_hex(6), **body.model_dump(), "at": _now()}
    items.append(item)
    await runtime.kv.set_value(_SPONSOR_KEY, items)
    _audit(runtime, "sponsor.create", body.title)
    return item


@zagros_admin_router.delete("/sponsor/{item_id}")
async def sponsor_delete(item_id: str, runtime=Depends(get_runtime)):
    await capture_snapshot(runtime, "sponsor", "before sponsor delete")
    items = [i for i in await _kv_list(runtime, _SPONSOR_KEY)
             if i.get("id") != item_id]
    await runtime.kv.set_value(_SPONSOR_KEY, items)
    return {"ok": True, "remaining": len(items)}


class SponsorManifestBody(BaseModel):
    manifest_url: str


@zagros_admin_router.post("/sponsor/import-manifest")
async def sponsor_import_manifest(body: SponsorManifestBody,
                                  runtime=Depends(get_runtime)):
    """Rebecca sponsor manifest: JSON list of {title,image,link,placement}."""
    try:
        data = await asyncio.to_thread(_http_json, body.manifest_url)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"manifest fetch failed: {exc}") from exc
    rows = data if isinstance(data, list) else data.get("items") or []
    await capture_snapshot(runtime, "sponsor", "before manifest import")
    items = await _kv_list(runtime, _SPONSOR_KEY)
    added = 0
    for row in rows:
        if not isinstance(row, dict) or not (row.get("title") or row.get("image")):
            continue
        items.append({
            "id": secrets.token_hex(6),
            "title": str(row.get("title") or "sponsor")[:160],
            "image_url": str(row.get("image") or row.get("image_url") or ""),
            "link_url": str(row.get("link") or row.get("link_url") or ""),
            "placement": row.get("placement") if row.get("placement")
            in {"header", "sidebar"} else "header",
            "window_start": str(row.get("window_start") or ""),
            "window_end": str(row.get("window_end") or ""),
            "weight": int(row.get("weight") or 1), "enabled": True,
            "at": _now(), "source": "manifest",
        })
        added += 1
    await runtime.kv.set_value(_SPONSOR_KEY, items)
    return {"ok": True, "added": added, "total": len(items)}


# ---------------------------------------------------------------- seasonal
class SeasonalBody(BaseModel):
    enabled: bool = False
    season: str = "auto"  # auto|snow|nowruz|yalda|rain
    density: int = 40


@zagros_admin_router.get("/ui/seasonal-overlay")
async def seasonal_get(runtime=Depends(get_runtime)):
    cfg = await _kv_dict(runtime, _SEASONAL_KEY)
    return {"enabled": bool(cfg.get("enabled")),
            "season": cfg.get("season") or "auto",
            "density": int(cfg.get("density") or 40),
            "note_fa": "پیش‌فرض خاموش است؛ فقط با انتخاب خودتان روشن می‌شود."}


@zagros_admin_router.put("/ui/seasonal-overlay")
async def seasonal_put(body: SeasonalBody, runtime=Depends(get_runtime)):
    if body.season not in {"auto", "snow", "nowruz", "yalda", "rain"}:
        raise HTTPException(422, "unknown season")
    cfg = {"enabled": body.enabled, "season": body.season,
           "density": max(5, min(body.density, 150))}
    await runtime.kv.set_value(_SEASONAL_KEY, cfg)
    return cfg


# ------------------------------------------------------- per-admin sub domain
class AdminDomainBody(BaseModel):
    admin: str = Field(min_length=1, max_length=64)
    base_url: str = ""  # empty clears


@zagros_admin_router.get("/subscription/admin-domains")
async def admin_domains_list(runtime=Depends(get_runtime)):
    return {"items": await _kv_dict(runtime, _ADMIN_DOMAIN_KEY)}


@zagros_admin_router.put("/subscription/admin-domains")
async def admin_domains_put(body: AdminDomainBody,
                            runtime=Depends(get_runtime)):
    base = body.base_url.strip().rstrip("/")
    if base and not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?", base):
        raise HTTPException(422, "base_url must look like https://sub.example.com[:port]")
    await capture_snapshot(runtime, "admin_domains", "before domain change")
    items = await _kv_dict(runtime, _ADMIN_DOMAIN_KEY)
    if base:
        items[body.admin.strip()] = base
    else:
        items.pop(body.admin.strip(), None)
    await runtime.kv.set_value(_ADMIN_DOMAIN_KEY, items)
    from app.platform import subscription_links
    subscription_links.invalidate()
    _audit(runtime, "subscription.admin_domain", body.admin, {"base": base})
    return {"items": items}


def admin_domain_for(runtime, admin_username: str | None) -> str | None:
    """Sync read used by subscription_links (cached there)."""
    if not admin_username or runtime is None:
        return None
    try:
        from app.persistence.models import SettingModel
        with runtime.session_factory() as s:
            row = s.get(SettingModel, _ADMIN_DOMAIN_KEY)
        if row is None or not row.value_json:
            return None
        value = row.value_json
        if isinstance(value, dict):
            return value.get(admin_username) or None
    except Exception:  # noqa: BLE001
        return None
    return None


# ------------------------------------------------------- notification rules
# Rebecca's four automatic rules, evaluated against real panel state.
_RULE_DEFS = [
    {"key": "admin_traffic", "unit": "percent", "threshold": 80,
     "title": "هشدار مصرف ترافیک ادمین",
     "body": "مصرف کاربران {username} به {percent}٪ سقف رسید ({usage} از {limit}).",
     "placeholders": ["username", "percent", "usage", "limit"]},
    {"key": "admin_expiry", "unit": "days", "threshold": 3,
     "title": "انقضای حساب ادمین نزدیک است",
     "body": "حساب {username} تا {days} روز دیگر ({expire_date}) منقضی می‌شود.",
     "placeholders": ["username", "days", "expire_date"]},
    {"key": "admin_users_limit", "unit": "percent", "threshold": 90,
     "title": "هشدار سقف تعداد کاربران ادمین",
     "body": "تعداد کاربران {username} به {percent}٪ سقف رسید ({usage} از {limit}).",
     "placeholders": ["username", "percent", "usage", "limit"]},
    {"key": "node_offline", "unit": "none", "threshold": 0,
     "title": "نود آفلاین شد",
     "body": "نود {node} آفلاین است. آخرین خطا: {error}",
     "placeholders": ["node", "error"]},
]


async def _rules(runtime) -> list[dict]:
    stored = await _kv_dict(runtime, _NOTIF_RULES_KEY)
    out = []
    for d in _RULE_DEFS:
        cur = stored.get(d["key"]) or {}
        out.append({**d,
                    "enabled": bool(cur.get("enabled", True)),
                    "threshold": int(cur.get("threshold", d["threshold"])),
                    "title": cur.get("title") or d["title"],
                    "body": cur.get("body") or d["body"]})
    return out


@zagros_admin_router.get("/notifications/rules")
async def notification_rules(runtime=Depends(get_runtime)):
    return {"items": await _rules(runtime)}


class RuleBody(BaseModel):
    enabled: bool = True
    threshold: int = 0
    title: str = ""
    body: str = ""


@zagros_admin_router.put("/notifications/rules/{key}")
async def notification_rule_put(key: str, body: RuleBody,
                                runtime=Depends(get_runtime)):
    if key not in {d["key"] for d in _RULE_DEFS}:
        raise HTTPException(404, "unknown rule")
    await capture_snapshot(runtime, "notification_rules", f"before {key}")
    stored = await _kv_dict(runtime, _NOTIF_RULES_KEY)
    stored[key] = body.model_dump()
    await runtime.kv.set_value(_NOTIF_RULES_KEY, stored)
    return {"items": await _rules(runtime)}


def _legacy_admin_limits() -> dict[str, dict]:
    """Legacy admins table (same DB after dbmerge): limits per username."""
    try:
        import app.db  # noqa: F401
        from app.db import SessionLocal
        from app.db.models import Admin as LegacyAdmin
        out = {}
        with SessionLocal() as s:
            for a in s.query(LegacyAdmin).all():
                out[a.username] = {
                    "max_users": a.max_users,
                    "expire_at": a.expire_at,
                    "traffic_consume_limit": a.traffic_consume_limit,
                    "is_sudo": bool(a.is_sudo),
                }
        return out
    except Exception:  # noqa: BLE001
        return {}


async def evaluate_notification_rules(runtime, *, force: bool = False) -> dict:
    """Fire enabled rules whose condition holds; dedupe per (rule, subject)
    for 24h so operators are not spammed every tick."""
    state = await _kv_dict(runtime, _NOTIF_RULES_STATE_KEY)
    last = float(state.get("last_eval") or 0)
    if not force and time.time() - last < 300:
        return {"evaluated": False, "reason": "throttled", "fired": []}
    rules = {r["key"]: r for r in await _rules(runtime)}
    fired: list[dict] = []
    sent_keys = dict(state.get("sent") or {})
    now_ts = time.time()

    def _should_fire(rule_key: str, subject: str) -> bool:
        k = f"{rule_key}:{subject}"
        if now_ts - float(sent_keys.get(k) or 0) < 86400:
            return False
        sent_keys[k] = now_ts
        return True

    def load():
        from sqlalchemy import func, select

        from app.persistence.models import (AdminModel, NodeModel, UserModel,
                                            UserUsageModel)
        with runtime.session_factory() as s:
            admins = {a.id: a.username for a in s.execute(
                select(AdminModel)).scalars().all()}
            per_admin: dict[str, dict] = {}
            rows = s.execute(
                select(UserModel.admin_id, func.count(UserModel.id),
                       func.coalesce(func.sum(
                           UserUsageModel.uplink_bytes
                           + UserUsageModel.downlink_bytes), 0))
                .outerjoin(UserUsageModel,
                           UserUsageModel.user_id == UserModel.id)
                .group_by(UserModel.admin_id)).all()
            for admin_id, count, usage in rows:
                name = admins.get(admin_id)
                if name:
                    per_admin[name] = {"users": int(count),
                                       "usage": int(usage or 0)}
            nodes = [{"name": n.name, "status": n.status,
                      "last_error": n.last_error}
                     for n in s.execute(select(NodeModel)).scalars().all()]
            return per_admin, nodes

    per_admin, nodes = await asyncio.to_thread(load)
    limits = await asyncio.to_thread(_legacy_admin_limits)
    notes = await _kv_list(runtime, _NOTIF_KEY)

    def _fire(rule: dict, subject: str, recipients: list[str], **fmt):
        if not rule["enabled"] or not _should_fire(rule["key"], subject):
            return
        title = rule["title"]
        body = rule["body"]
        for k, v in fmt.items():
            body = body.replace("{" + k + "}", str(v))
            title = title.replace("{" + k + "}", str(v))
        note = {"id": secrets.token_hex(8), "at": _now(), "sender": "system",
                "title": title, "body": body, "level": "warning",
                "recipients": recipients, "read_by": [],
                "rule": rule["key"]}
        notes.append(note)
        fired.append({"rule": rule["key"], "subject": subject,
                      "title": title})

    for username, stats in per_admin.items():
        lim = limits.get(username) or {}
        rule = rules["admin_traffic"]
        cap = lim.get("traffic_consume_limit")
        if cap:
            pct = int(stats["usage"] * 100 / cap)
            if pct >= rule["threshold"]:
                _fire(rule, username, [username], username=username,
                      percent=pct, usage=stats["usage"], limit=cap)
        rule = rules["admin_users_limit"]
        cap = lim.get("max_users")
        if cap:
            pct = int(stats["users"] * 100 / cap)
            if pct >= rule["threshold"]:
                _fire(rule, username, [username], username=username,
                      percent=pct, usage=stats["users"], limit=cap)
        rule = rules["admin_expiry"]
        exp = lim.get("expire_at")
        if exp:
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            if 0 <= days <= rule["threshold"]:
                _fire(rule, username, [username], username=username,
                      days=days, expire_date=exp.date().isoformat())
    rule = rules["node_offline"]
    for node in nodes:
        if node["status"] not in {"connected", "healthy", "online"}:
            _fire(rule, node["name"], [], node=node["name"],
                  error=node["last_error"] or node["status"])
    if fired:
        await runtime.kv.set_value(_NOTIF_KEY, notes[-500:])
    state["last_eval"] = now_ts
    state["sent"] = {k: v for k, v in sent_keys.items()
                     if now_ts - float(v) < 7 * 86400}
    await runtime.kv.set_value(_NOTIF_RULES_STATE_KEY, state)
    return {"evaluated": True, "fired": fired,
            "admins_checked": len(per_admin), "nodes_checked": len(nodes)}


@zagros_admin_router.post("/notifications/rules/evaluate")
async def notification_rules_evaluate(runtime=Depends(get_runtime)):
    return await evaluate_notification_rules(runtime, force=True)


# ---------------------------------------------------------- advanced search
def searchmatch(haystack: str, query: str, *, match_case: bool = False,
                whole_word: bool = False) -> bool:
    """Rebecca searchmatch semantics: substring, optional case/whole-word."""
    q = query.strip()
    if not q:
        return True
    hay = haystack or ""
    if whole_word:
        def norm(v: str) -> str:
            return " " + re.sub(r"[^\w]+", " ", v, flags=re.UNICODE).strip() + " "
        hay, q = norm(hay), norm(q).strip()
        q = f" {q} "
    if not match_case:
        hay, q = hay.lower(), q.lower()
    return q in hay


@zagros_admin_router.get("/search/advanced")
async def advanced_search(q: str = "", match_case: bool = False,
                          whole_word: bool = False, types: str = "",
                          limit: int = 100, runtime=Depends(get_runtime)):
    """Search users/admins/nodes/inbounds/hosts/outbounds/services at once."""
    wanted = {t.strip() for t in types.split(",") if t.strip()} or {
        "users", "admins", "nodes", "inbounds", "hosts", "outbounds"}
    limit = max(1, min(limit, 500))

    def load():
        from sqlalchemy import select

        from app.persistence.models import (AdminModel, CoreInboundModel,
                                            NodeModel, RHostModel, UserModel)
        out: dict[str, list] = {}
        with runtime.session_factory() as s:
            if "users" in wanted:
                out["users"] = [
                    {"username": u.username, "status": u.status,
                     "note": u.note, "service_id": u.service_id}
                    for u in s.execute(select(UserModel).limit(5000)).scalars()
                    if searchmatch(f"{u.username} {u.note or ''} {u.status}",
                                   q, match_case=match_case,
                                   whole_word=whole_word)][:limit]
            if "admins" in wanted:
                out["admins"] = [
                    {"username": a.username, "is_sudo": bool(a.is_sudo)}
                    for a in s.execute(select(AdminModel)).scalars()
                    if searchmatch(a.username, q, match_case=match_case,
                                   whole_word=whole_word)][:limit]
            if "nodes" in wanted:
                out["nodes"] = [
                    {"id": n.id, "name": n.name, "address": n.address,
                     "status": n.status}
                    for n in s.execute(select(NodeModel)).scalars()
                    if searchmatch(f"{n.name} {n.address} {n.status}", q,
                                   match_case=match_case,
                                   whole_word=whole_word)][:limit]
            if "inbounds" in wanted:
                out["inbounds"] = [
                    {"core_id": i.core_id, "tag": i.tag,
                     "protocol": i.protocol}
                    for i in s.execute(select(CoreInboundModel)).scalars()
                    if searchmatch(f"{i.core_id} {i.tag} {i.protocol}", q,
                                   match_case=match_case,
                                   whole_word=whole_word)][:limit]
            if "hosts" in wanted:
                try:
                    out["hosts"] = [
                        {"id": h.id, "core_id": h.core_id,
                         "inbound_tag": h.inbound_tag,
                         "is_disabled": bool(h.is_disabled)}
                        for h in s.execute(select(RHostModel)).scalars()
                        if searchmatch(f"{h.core_id} {h.inbound_tag}", q,
                                       match_case=match_case,
                                       whole_word=whole_word)][:limit]
                except Exception:  # noqa: BLE001
                    out["hosts"] = []
        return out

    results = await asyncio.to_thread(load)
    if "outbounds" in wanted:
        from app.platform.admin_api import _load_outbounds
        results["outbounds"] = [
            {"name": o.name, "kind": o.kind.value, "enabled": o.enabled}
            for o in await _load_outbounds(runtime)
            if searchmatch(f"{o.name} {o.kind.value}", q,
                           match_case=match_case,
                           whole_word=whole_word)][:limit]
    return {"query": q, "match_case": match_case, "whole_word": whole_word,
            "results": results,
            "total": sum(len(v) for v in results.values())}


# ---------------------------------------------------------- access insights
@zagros_admin_router.get("/access/insights")
async def access_insights(window_hours: int = 24, q: str = "",
                          limit: int = 100, runtime=Depends(get_runtime)):
    """Rebecca Access Insights: who connected from where, across nodes/cores,
    aggregated from the real IP-activity ledger."""
    since = datetime.now(timezone.utc) - timedelta(
        hours=max(1, min(window_hours, 24 * 30)))
    limit = max(1, min(limit, 500))

    def load():
        from sqlalchemy import select

        from app.persistence.models import (IPActivityModel, NodeModel,
                                            UserModel)
        with runtime.session_factory() as s:
            rows = s.execute(
                select(IPActivityModel, UserModel.username, NodeModel.name)
                .join(UserModel, UserModel.id == IPActivityModel.user_id)
                .outerjoin(NodeModel,
                           NodeModel.id == IPActivityModel.node_id)
                .where(IPActivityModel.last_seen >= since)
                .order_by(IPActivityModel.last_seen.desc())
                .limit(20000)).all()
        records = []
        for act, username, node_name in rows:
            rec = {"username": username, "ip": act.ip,
                   "core_id": act.core_id, "node": node_name,
                   "first_seen": act.first_seen.isoformat()
                   if act.first_seen else None,
                   "last_seen": act.last_seen.isoformat()
                   if act.last_seen else None}
            if q and not searchmatch(
                    f"{username} {act.ip} {act.core_id} {node_name or ''}", q):
                continue
            records.append(rec)
        by_ip: dict[str, dict] = {}
        by_user: dict[str, dict] = {}
        by_node: dict[str, int] = {}
        by_core: dict[str, int] = {}
        for r in records:
            ip = by_ip.setdefault(r["ip"], {"ip": r["ip"], "users": set(),
                                            "cores": set(), "nodes": set(),
                                            "last_seen": r["last_seen"]})
            ip["users"].add(r["username"]); ip["cores"].add(r["core_id"])
            if r["node"]:
                ip["nodes"].add(r["node"])
            u = by_user.setdefault(r["username"],
                                   {"username": r["username"], "ips": set(),
                                    "cores": set(), "nodes": set(),
                                    "last_seen": r["last_seen"]})
            u["ips"].add(r["ip"]); u["cores"].add(r["core_id"])
            if r["node"]:
                u["nodes"].add(r["node"])
            by_node[r["node"] or "master"] = \
                by_node.get(r["node"] or "master", 0) + 1
            by_core[r["core_id"]] = by_core.get(r["core_id"], 0) + 1
        def _fin(d: dict) -> list:
            out = []
            for v in d.values():
                out.append({k: (sorted(val) if isinstance(val, set) else val)
                            for k, val in v.items()})
            return out
        ips = sorted(_fin(by_ip), key=lambda x: -len(x["users"]))[:limit]
        users = sorted(_fin(by_user), key=lambda x: -len(x["ips"]))[:limit]
        shared = [i for i in ips if len(i["users"]) > 1]
        return {"window_hours": window_hours, "records": len(records),
                "unique_ips": len(by_ip), "unique_users": len(by_user),
                "shared_ips": shared, "by_ip": ips, "by_user": users,
                "by_node": by_node, "by_core": by_core,
                "recent": records[:limit]}

    return await asyncio.to_thread(load)


# ------------------------------------------------------------- speed splits
@zagros_admin_router.get("/speeds/breakdown")
async def speeds_breakdown(window_minutes: int = 5,
                           runtime=Depends(get_runtime)):
    """Real per-admin speed (usage journal deltas over the window, all
    cores) + per-inbound speed (Xray inbound counters sampled between
    calls; first call establishes the baseline)."""
    window = max(1, min(window_minutes, 60))
    since = datetime.now(timezone.utc) - timedelta(minutes=window)

    def load_admins():
        from sqlalchemy import func, select

        from app.persistence.models import (AdminModel, UsageRecordModel,
                                            UserModel)
        with runtime.session_factory() as s:
            rows = s.execute(
                select(AdminModel.username,
                       func.coalesce(func.sum(UsageRecordModel.uplink_bytes), 0),
                       func.coalesce(func.sum(UsageRecordModel.downlink_bytes), 0),
                       func.count(func.distinct(UsageRecordModel.user_id)))
                .join(UserModel, UserModel.admin_id == AdminModel.id)
                .join(UsageRecordModel,
                      UsageRecordModel.user_id == UserModel.id)
                .where(UsageRecordModel.recorded_at >= since)
                .group_by(AdminModel.username)).all()
            core_rows = s.execute(
                select(UsageRecordModel.core_id,
                       func.coalesce(func.sum(UsageRecordModel.uplink_bytes), 0),
                       func.coalesce(func.sum(UsageRecordModel.downlink_bytes), 0))
                .where(UsageRecordModel.recorded_at >= since)
                .group_by(UsageRecordModel.core_id)).all()
        secs = window * 60
        admins = [{"admin": name, "users_active": int(users),
                   "uplink_bps": int(up * 8 / secs),
                   "downlink_bps": int(down * 8 / secs),
                   "window_bytes": int(up + down)}
                  for name, up, down, users in rows]
        cores = [{"core_id": cid, "uplink_bps": int(up * 8 / secs),
                  "downlink_bps": int(down * 8 / secs),
                  "window_bytes": int(up + down)}
                 for cid, up, down in core_rows]
        return admins, cores

    admins, cores = await asyncio.to_thread(load_admins)

    # Per-inbound: Xray stats API counters (statsInbound* enabled in config).
    inbounds: list[dict] = []
    inbound_note = ""
    try:
        counters = await asyncio.to_thread(_xray_inbound_counters)
    except Exception as exc:  # noqa: BLE001
        counters = {}
        inbound_note = f"شمارنده اینباند اکسری در دسترس نیست: {exc}"
    if counters:
        prev = await _kv_dict(runtime, _SPEED_SAMPLE_KEY)
        prev_ts = float(prev.get("ts") or 0)
        prev_counters = prev.get("counters") or {}
        now_ts = time.time()
        dt = now_ts - prev_ts
        for tag, cur in sorted(counters.items()):
            old = prev_counters.get(tag) or {}
            if dt >= 5 and old:
                inbounds.append({
                    "tag": tag,
                    "uplink_bps": max(0, int((cur["up"] - old.get("up", 0))
                                             * 8 / dt)),
                    "downlink_bps": max(0, int((cur["down"]
                                                - old.get("down", 0))
                                               * 8 / dt)),
                    "total_up": cur["up"], "total_down": cur["down"],
                    "sample_seconds": round(dt, 1)})
            else:
                inbounds.append({"tag": tag, "uplink_bps": None,
                                 "downlink_bps": None,
                                 "total_up": cur["up"],
                                 "total_down": cur["down"],
                                 "sample_seconds": None})
        if dt >= 5 or not prev_ts:
            await runtime.kv.set_value(
                _SPEED_SAMPLE_KEY, {"ts": now_ts, "counters": counters})
        if not prev_ts:
            inbound_note = ("نمونه اول ثبت شد؛ چند ثانیه بعد دوباره بزنید تا "
                            "سرعت لحظه‌ای هر اینباند حساب شود.")
    return {"window_minutes": window, "admins": admins, "cores": cores,
            "inbounds": inbounds, "inbound_note_fa": inbound_note,
            "note_fa": "سرعت ادمین از دفتر مصرف واقعی همه هسته‌ها در بازه "
                       "حساب شده؛ سرعت اینباند از شمارنده خود اکسری."}


def _xray_inbound_counters() -> dict[str, dict]:
    """Query the live Xray stats API for per-inbound counters."""
    import app.xray as xray_pkg  # noqa: F401  (legacy stack init)
    from app import xray as _x  # type: ignore
    api = _x.api
    out: dict[str, dict] = {}
    for stat in api.get_inbounds_stats(reset=False, timeout=10):
        # StatResponse(name=tag, type="inbound", link="uplink|downlink")
        slot = out.setdefault(stat.name, {"up": 0, "down": 0})
        if stat.link == "uplink":
            slot["up"] += int(stat.value)
        elif stat.link == "downlink":
            slot["down"] += int(stat.value)
    return out


# ------------------------------------------------------------------ HAProxy
# Real HAProxy (apt binary in the image) doing SNI-based TCP routing:
# one public port, many TLS backends chosen by the ClientHello SNI.
class HAProxyRule(BaseModel):
    sni: str = Field(min_length=1, max_length=253)
    backend_host: str = Field(min_length=1, max_length=253)
    backend_port: int = Field(ge=1, le=65535)


class HAProxyBody(BaseModel):
    listen_port: int = Field(default=8443, ge=1, le=65535)
    rules: list[HAProxyRule] = Field(default_factory=list)
    default_backend: str = ""  # host:port for unknown SNI, empty = reject


def _haproxy_dir() -> Path:
    d = _data_dir() / "haproxy"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _haproxy_cfg(cfg: dict) -> str:
    lines = [
        "# generated by Zagros panel — HAProxy SNI routing",
        "global",
        "    maxconn 4096",
        "    log stdout format raw local0",
        "defaults",
        "    mode tcp",
        "    timeout connect 10s",
        "    timeout client 1h",
        "    timeout server 1h",
        "frontend sni_front",
        f"    bind *:{int(cfg.get('listen_port') or 8443)}",
        "    tcp-request inspect-delay 5s",
        "    tcp-request content accept if { req_ssl_hello_type 1 }",
    ]
    for i, rule in enumerate(cfg.get("rules") or []):
        sni = re.sub(r"[^A-Za-z0-9.\-*]", "", rule["sni"].lower())
        lines.append(
            f"    use_backend be_{i} if {{ req_ssl_sni -i {sni} }}")
    default = (cfg.get("default_backend") or "").strip()
    if default:
        lines.append("    default_backend be_default")
    lines.append("")
    for i, rule in enumerate(cfg.get("rules") or []):
        lines += [f"backend be_{i}",
                  f"    server s1 {rule['backend_host']}:"
                  f"{int(rule['backend_port'])} check"]
    if default:
        lines += ["backend be_default", f"    server s1 {default} check"]
    return "\n".join(lines) + "\n"


_haproxy_proc: subprocess.Popen | None = None


def _haproxy_status(cfg: dict) -> dict:
    global _haproxy_proc
    running = _haproxy_proc is not None and _haproxy_proc.poll() is None
    pid_file = _haproxy_dir() / "haproxy.pid"
    if not running and pid_file.exists():
        try:
            pid = int(pid_file.read_text().strip())
            os.kill(pid, 0)
            running = True
        except Exception:  # noqa: BLE001
            running = False
    return {"installed": shutil.which("haproxy") is not None,
            "running": running, "config": cfg,
            "listen_port": cfg.get("listen_port") or 8443}


@zagros_admin_router.get("/haproxy")
async def haproxy_get(runtime=Depends(get_runtime)):
    cfg = await _kv_dict(runtime, _HAPROXY_KEY)
    cfg.setdefault("listen_port", 8443)
    cfg.setdefault("rules", [])
    cfg.setdefault("default_backend", "")
    return {**_haproxy_status(cfg), "preview": _haproxy_cfg(cfg)}


@zagros_admin_router.put("/haproxy")
async def haproxy_put(body: HAProxyBody, runtime=Depends(get_runtime)):
    cfg = body.model_dump()
    for rule in cfg["rules"]:
        if not re.fullmatch(r"[A-Za-z0-9.\-*]+", rule["sni"]):
            raise HTTPException(422, f"invalid SNI: {rule['sni']}")
    if cfg["default_backend"] and not re.fullmatch(
            r"[A-Za-z0-9.\-]+:\d+", cfg["default_backend"]):
        raise HTTPException(422, "default_backend must be host:port")
    await capture_snapshot(runtime, "haproxy", "before haproxy change")
    await runtime.kv.set_value(_HAPROXY_KEY, cfg)
    (_haproxy_dir() / "haproxy.cfg").write_text(_haproxy_cfg(cfg))
    return {**_haproxy_status(cfg), "preview": _haproxy_cfg(cfg)}


@zagros_admin_router.post("/haproxy/validate")
async def haproxy_validate(runtime=Depends(get_runtime)):
    cfg = await _kv_dict(runtime, _HAPROXY_KEY)
    path = _haproxy_dir() / "haproxy.cfg"
    path.write_text(_haproxy_cfg(cfg))
    binary = shutil.which("haproxy")
    if not binary:
        raise HTTPException(501, "haproxy binary is not installed in this "
                                 "image; rebuild with the haproxy package")
    proc = await asyncio.to_thread(
        subprocess.run, [binary, "-c", "-f", str(path)],
        capture_output=True, text=True, timeout=30)
    return {"ok": proc.returncode == 0,
            "output": (proc.stdout + proc.stderr)[-2000:]}


@zagros_admin_router.post("/haproxy/start")
async def haproxy_start(runtime=Depends(get_runtime)):
    global _haproxy_proc
    cfg = await _kv_dict(runtime, _HAPROXY_KEY)
    if not cfg.get("rules"):
        raise HTTPException(422, "no SNI rules configured")
    binary = shutil.which("haproxy")
    if not binary:
        raise HTTPException(501, "haproxy binary is not installed in this image")
    path = _haproxy_dir() / "haproxy.cfg"
    path.write_text(_haproxy_cfg(cfg))
    check = await asyncio.to_thread(
        subprocess.run, [binary, "-c", "-f", str(path)],
        capture_output=True, text=True, timeout=30)
    if check.returncode != 0:
        raise HTTPException(422, "haproxy config invalid: "
                                 + (check.stdout + check.stderr)[-1000:])
    if _haproxy_proc is not None and _haproxy_proc.poll() is None:
        return {**_haproxy_status(cfg), "note_fa": "از قبل در حال اجراست."}
    log = open(_haproxy_dir() / "haproxy.log", "ab")
    _haproxy_proc = subprocess.Popen(
        [binary, "-f", str(path)], stdout=log, stderr=log,
        start_new_session=True)
    (_haproxy_dir() / "haproxy.pid").write_text(str(_haproxy_proc.pid))
    await asyncio.sleep(1.0)
    if _haproxy_proc.poll() is not None:
        tail = (_haproxy_dir() / "haproxy.log").read_bytes()[-1500:]
        raise HTTPException(502, "haproxy exited: "
                                 + tail.decode("utf-8", "replace"))
    _audit(runtime, "haproxy.start", str(cfg.get("listen_port")))
    return _haproxy_status(cfg)


@zagros_admin_router.post("/haproxy/stop")
async def haproxy_stop(runtime=Depends(get_runtime)):
    global _haproxy_proc
    stopped = False
    if _haproxy_proc is not None and _haproxy_proc.poll() is None:
        _haproxy_proc.terminate()
        stopped = True
    pid_file = _haproxy_dir() / "haproxy.pid"
    if pid_file.exists():
        try:
            os.kill(int(pid_file.read_text().strip()), signal.SIGTERM)
            stopped = True
        except Exception:  # noqa: BLE001
            pass
        pid_file.unlink(missing_ok=True)
    _haproxy_proc = None
    cfg = await _kv_dict(runtime, _HAPROXY_KEY)
    return {**_haproxy_status(cfg), "stopped": stopped}


# ------------------------------------------------------------ external apps
# Rebecca external-app hosting (MirzaBot & friends): upload an archive,
# files are hosted, an optional start command runs as a managed process
# and is reverse-proxied under the panel. Sudo/operator surface only —
# the same trust level as Rebecca (the operator uploads their own bot).
def _extapps_dir() -> Path:
    d = _data_dir() / "external-apps"
    d.mkdir(parents=True, exist_ok=True)
    return d


_extapp_procs: dict[str, subprocess.Popen] = {}


def _extapp_view(app: dict) -> dict:
    proc = _extapp_procs.get(app["name"])
    root = _extapps_dir() / app["name"]
    files = []
    if root.exists():
        for p in sorted(root.rglob("*")):
            if p.is_file():
                files.append({"path": str(p.relative_to(root)),
                              "bytes": p.stat().st_size})
            if len(files) >= 500:
                break
    return {**app, "running": bool(proc and proc.poll() is None),
            "pid": proc.pid if proc and proc.poll() is None else None,
            "files": files}


@zagros_admin_router.get("/external-apps")
async def external_apps_list(runtime=Depends(get_runtime)):
    apps = await _kv_list(runtime, _EXTAPPS_KEY)
    return {"items": [_extapp_view(a) for a in apps]}


@zagros_admin_router.post("/external-apps/{name}/upload")
async def external_app_upload(name: str, file: UploadFile = File(...),
                              runtime=Depends(get_runtime)):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9\-_.]{1,63}", name):
        raise HTTPException(422, "invalid app name")
    data = await file.read()
    if len(data) > 200 * 1024 * 1024:
        raise HTTPException(413, "archive too large (200MB max)")
    root = _extapps_dir() / name
    root.mkdir(parents=True, exist_ok=True)

    def _extract() -> int:
        count = 0
        def _safe(member: str) -> Path:
            dest = (root / member).resolve()
            if not str(dest).startswith(str(root.resolve())):
                raise HTTPException(422, f"unsafe path in archive: {member}")
            return dest
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    dest = _safe(info.filename)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(info))
                    count += 1
        else:
            try:
                tf = tarfile.open(fileobj=io.BytesIO(data))
            except tarfile.TarError:
                # single plain file upload
                dest = _safe(file.filename or "file.bin")
                dest.write_bytes(data)
                return 1
            with tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    dest = _safe(member.name)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    src = tf.extractfile(member)
                    dest.write_bytes(src.read() if src else b"")
                    count += 1
        return count

    count = await asyncio.to_thread(_extract)
    await capture_snapshot(runtime, "external_apps", f"before upload {name}")
    apps = await _kv_list(runtime, _EXTAPPS_KEY)
    if not any(a["name"] == name for a in apps):
        apps.append({"name": name, "command": "", "port": None,
                     "created_at": _now(), "created_by": _actor()})
        await runtime.kv.set_value(_EXTAPPS_KEY, apps)
    _audit(runtime, "external_app.upload", name, {"files": count})
    app = next(a for a in apps if a["name"] == name)
    return {**_extapp_view(app), "extracted_files": count}


class ExternalAppBody(BaseModel):
    command: str = ""       # argv split on spaces, no shell
    port: int | None = None  # port the app listens on (for proxy)


@zagros_admin_router.put("/external-apps/{name}")
async def external_app_put(name: str, body: ExternalAppBody,
                           runtime=Depends(get_runtime)):
    apps = await _kv_list(runtime, _EXTAPPS_KEY)
    for app in apps:
        if app["name"] == name:
            app["command"] = body.command.strip()
            app["port"] = body.port
            await runtime.kv.set_value(_EXTAPPS_KEY, apps)
            return _extapp_view(app)
    raise HTTPException(404, "app not found; upload it first")


@zagros_admin_router.post("/external-apps/{name}/start")
async def external_app_start(name: str, runtime=Depends(get_runtime)):
    apps = await _kv_list(runtime, _EXTAPPS_KEY)
    app = next((a for a in apps if a["name"] == name), None)
    if app is None:
        raise HTTPException(404, "app not found")
    if not app.get("command"):
        raise HTTPException(422, "no start command configured")
    proc = _extapp_procs.get(name)
    if proc and proc.poll() is None:
        return _extapp_view(app)
    import shlex
    argv = shlex.split(app["command"])
    env = {**os.environ, "PORT": str(app.get("port") or "")}
    log = open(_extapps_dir() / f"{name}.log", "ab")
    proc = subprocess.Popen(argv, cwd=str(_extapps_dir() / name), env=env,
                            stdout=log, stderr=log, start_new_session=True)
    _extapp_procs[name] = proc
    await asyncio.sleep(1.0)
    _audit(runtime, "external_app.start", name)
    return _extapp_view(app)


@zagros_admin_router.post("/external-apps/{name}/stop")
async def external_app_stop(name: str, runtime=Depends(get_runtime)):
    proc = _extapp_procs.pop(name, None)
    stopped = False
    if proc and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:  # noqa: BLE001
            proc.terminate()
        stopped = True
    apps = await _kv_list(runtime, _EXTAPPS_KEY)
    app = next((a for a in apps if a["name"] == name), {"name": name})
    return {**_extapp_view(app), "stopped": stopped}


@zagros_admin_router.delete("/external-apps/{name}")
async def external_app_delete(name: str, runtime=Depends(get_runtime)):
    await external_app_stop(name, runtime)
    await capture_snapshot(runtime, "external_apps", f"before delete {name}")
    apps = [a for a in await _kv_list(runtime, _EXTAPPS_KEY)
            if a["name"] != name]
    await runtime.kv.set_value(_EXTAPPS_KEY, apps)
    shutil.rmtree(_extapps_dir() / name, ignore_errors=True)
    return {"ok": True, "remaining": len(apps)}


@zagros_admin_router.get("/external-apps/{name}/files/{path:path}")
async def external_app_file(name: str, path: str,
                            runtime=Depends(get_runtime)):
    root = (_extapps_dir() / name).resolve()
    dest = (root / path).resolve()
    if not str(dest).startswith(str(root)) or not dest.is_file():
        raise HTTPException(404, "file not found")
    return FileResponse(dest)


@zagros_admin_router.api_route(
    "/external-apps/{name}/proxy/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def external_app_proxy(name: str, path: str, request: Request,
                             runtime=Depends(get_runtime)):
    apps = await _kv_list(runtime, _EXTAPPS_KEY)
    app = next((a for a in apps if a["name"] == name), None)
    if app is None or not app.get("port"):
        raise HTTPException(404, "app has no proxy port configured")
    body = await request.body()
    url = f"http://127.0.0.1:{int(app['port'])}/{path}"
    if request.url.query:
        url += "?" + request.url.query

    def _call():
        req = urllib.request.Request(
            url, data=body or None, method=request.method,
            headers={"Content-Type": request.headers.get(
                "content-type", "application/octet-stream")})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.headers.get_content_type(), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, "text/plain", exc.read()

    status, ctype, payload = await asyncio.to_thread(_call)
    return Response(payload, status_code=status, media_type=ctype)


# ---------------------------------------------------------------- node ops
@zagros_admin_router.post("/nodes/{node_id}/usage/reset")
async def node_usage_reset(node_id: int, runtime=Depends(get_runtime)):
    """Rebecca node usage reset: zero the node's cumulative aggregate and
    journal a reset marker (user quotas are untouched)."""
    def _reset():
        from sqlalchemy import select

        from app.persistence.models import NodeModel, UsageAggregateModel
        with runtime.session_factory() as s:
            node = s.get(NodeModel, node_id)
            if node is None:
                return None
            before = {}
            for dim in (f"node:{node_id}", f"node:{node.name}"):
                row = s.execute(select(UsageAggregateModel).where(
                    UsageAggregateModel.dimension == dim)).scalar_one_or_none()
                if row is not None:
                    before[dim] = {"up": row.uplink_bytes,
                                   "down": row.downlink_bytes}
                    row.uplink_bytes = 0
                    row.downlink_bytes = 0
            s.commit()
            return {"node": node.name, "before": before}
    out = await asyncio.to_thread(_reset)
    if out is None:
        raise HTTPException(404, "node not found")
    _audit(runtime, "node.usage.reset", str(node_id), out)
    return {"ok": True, **out,
            "note_fa": "مصرف تجمعی نود صفر شد؛ سهمیه کاربران دست نخورد."}


class NodeCertBody(BaseModel):
    domain: str = ""
    email: str = ""


@zagros_admin_router.post("/nodes/{node_id}/certificate/issue")
async def node_certificate_issue(node_id: int, body: NodeCertBody,
                                 runtime=Depends(get_runtime)):
    """Rebecca issue-on-node: ACME-issue a real cert for the node's domain
    into the panel cert store (named node-<id>-<domain>). Pushing it into
    the node agent needs an agent host-action endpoint the current agent
    does not expose — that limit is reported, not hidden."""
    def _node():
        from app.persistence.models import NodeModel
        with runtime.session_factory() as s:
            n = s.get(NodeModel, node_id)
            return None if n is None else {"name": n.name,
                                           "address": n.address}
    node = await asyncio.to_thread(_node)
    if node is None:
        raise HTTPException(404, "node not found")
    domain = body.domain.strip() or node["address"]
    try:
        ipaddress.ip_address(domain)
        raise HTTPException(
            422, "ACME cannot issue for a bare IP; give the node's domain "
                 "(DNS must point at the node, port 80 reachable there or "
                 "use DNS-01 via the Certificates page)")
    except ValueError:
        pass
    from app.platform import acme
    try:
        result = await asyncio.to_thread(
            acme.issue, str(_data_dir()), domain,
            email=body.email or None)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"ACME issuance failed: {exc}") from exc
    _audit(runtime, "node.certificate.issue", str(node_id),
           {"domain": domain})
    return {"ok": True, "node": node["name"], "domain": domain,
            "result": result if isinstance(result, dict) else str(result),
            "agent_push": "unsupported",
            "note_fa": "گواهی صادر و در انبار گواهی پنل ذخیره شد. نصب خودکار "
                       "روی ایجنت نود نیازمند endpoint میزبانی در ایجنت است "
                       "که نسخه فعلی ایجنت ندارد؛ فایل‌ها از صفحه گواهی‌ها "
                       "قابل دانلودند."}


@zagros_admin_router.post("/nodes/{node_id}/reboot")
async def node_reboot(node_id: int, runtime=Depends(get_runtime)):
    """Rebecca reboot-host: ask the node agent to reboot its host. The
    current Zagros agent exposes no host-action endpoint, so this fails
    honestly with the agent's answer instead of faking a reboot."""
    from app.nodes.service import _client, _get_row
    try:
        row = await asyncio.to_thread(_get_row, runtime, node_id)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(404, f"node not found: {exc}") from exc
    if row is None:
        raise HTTPException(404, "node not found")
    try:
        client = _client(runtime, row)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(501, f"node is not paired/reachable: {exc}") from exc
    try:
        result = await asyncio.to_thread(
            client._request, "POST", "/host/reboot", payload={})
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            501, "node agent does not support host reboot "
                 f"(agent answered: {type(exc).__name__}: {exc}). "
                 "Reboot the host from its cloud console / SSH; panel-side "
                 "core restart is available in the Nodes page.") from exc
    _audit(runtime, "node.reboot", str(node_id))
    return {"ok": True, "result": result}


# ---------------------------------------------------------------- API docs
@zagros_admin_router.get("/api-docs/routes")
async def api_docs_routes(request: Request, q: str = "",
                          runtime=Depends(get_runtime)):
    """In-dashboard API documentation data: every live route, grouped."""
    groups: dict[str, list] = {}
    for route in request.app.routes:
        path = getattr(route, "path", "")
        methods = sorted(getattr(route, "methods", None) or [])
        if not path or not methods:
            continue
        if q and q.lower() not in path.lower():
            continue
        group = path.strip("/").split("/")[1] if path.startswith("/api/") \
            else path.strip("/").split("/")[0] or "root"
        groups.setdefault(group, []).append({
            "path": path, "methods": [m for m in methods
                                      if m not in {"HEAD", "OPTIONS"}],
            "name": getattr(route, "name", ""),
            "summary": (getattr(route, "endpoint", None).__doc__ or "")
            .strip().split("\n")[0][:160]
            if getattr(route, "endpoint", None) else "",
        })
    for items in groups.values():
        items.sort(key=lambda r: r["path"])
    return {"groups": {k: groups[k] for k in sorted(groups)},
            "total": sum(len(v) for v in groups.values()),
            "openapi_url": "/openapi.json", "swagger_url": "/docs"}


# --------------------------------------------------------- outbound helpers
def _wg_keypair() -> tuple[str, str]:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey)
    from cryptography.hazmat.primitives import serialization
    key = X25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.Raw,
                             serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return (base64.b64encode(priv).decode(),
            base64.b64encode(pub).decode())


async def _upsert_outbound(runtime, name: str, kind: str,
                           settings: dict) -> dict:
    from app.cores.outbounds.model import Outbound, OutboundKind
    from app.platform.admin_api import _load_outbounds, _save_outbounds
    await capture_snapshot(runtime, "outbounds", f"before helper {name}")
    existing = [o for o in await _load_outbounds(runtime) if o.name != name]
    ob = Outbound(name=name, kind=OutboundKind(kind), settings=settings)
    await _save_outbounds(runtime, [*existing, ob])
    _audit(runtime, "outbound.helper.create", name, {"kind": kind})
    return {"name": name, "kind": kind,
            "note_fa": "خروجی ساخته شد؛ برای اعمال روی هسته‌ها از صفحه "
                       "خروجی‌ها deploy بزنید و در مسیریابی قانونش را بسازید."}


@zagros_admin_router.get("/outbound-helpers")
async def outbound_helpers_status(runtime=Depends(get_runtime)):
    return {"helpers": [
        {"id": "warp", "name_fa": "WARP کلادفلر (ثبت خودکار)",
         "needs": "هیچ حسابی لازم نیست"},
        {"id": "nord", "name_fa": "NordVPN (NordLynx)",
         "needs": "توکن دسترسی Nord + انتخاب کشور/سرور"},
        {"id": "mullvad", "name_fa": "Mullvad (WireGuard)",
         "needs": "شماره حساب Mullvad + انتخاب رله"},
        {"id": "windscribe", "name_fa": "Windscribe (WireGuard)",
         "needs": "کانفیگ WireGuard از حساب Windscribe (Config Generator)"},
        {"id": "psiphon", "name_fa": "Psiphon (SOCKS محلی)",
         "needs": "دانلود باینری رسمی Psiphon در اولین اجرا"},
        {"id": "tor", "name_fa": "Tor (SOCKS محلی)",
         "needs": "باینری tor داخل ایمیج"},
    ], "tor_installed": shutil.which("tor") is not None,
        "psiphon_binary": str(_psiphon_binary()) if _psiphon_binary() else None}


class WarpBody(BaseModel):
    name: str = "warp"
    license_key: str = ""


@zagros_admin_router.post("/outbound-helpers/warp/register")
async def warp_register(body: WarpBody, runtime=Depends(get_runtime)):
    """Cloudflare WARP auto-register (Rebecca /core/warp/register): create
    a free WARP account, receive peer+endpoint, save a WireGuard outbound."""
    priv, pub = _wg_keypair()
    payload = {"key": pub, "install_id": secrets.token_hex(11),
               "fcm_token": "", "tos": _now(), "model": "zagros-panel",
               "serial_number": secrets.token_hex(8), "locale": "en_US"}
    try:
        reg = await asyncio.to_thread(
            _http_json, "https://api.cloudflareclient.com/v0a2158/reg",
            method="POST", payload=payload,
            headers={"CF-Client-Version": "a-6.10-2158"})
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"WARP registration failed: {exc}") from exc
    config = reg.get("config") or {}
    peers = config.get("peers") or []
    if not peers:
        raise HTTPException(502, f"WARP registration returned no peer: "
                                 f"{str(reg)[:300]}")
    peer = peers[0]
    endpoint = (peer.get("endpoint") or {})
    host_port = endpoint.get("host") or "engage.cloudflareclient.com:2408"
    host, _, port = host_port.rpartition(":")
    iface = config.get("interface") or {}
    addresses = iface.get("addresses") or {}
    local = [f"{addresses.get('v4')}/32"] if addresses.get("v4") else \
        ["172.16.0.2/32"]
    if addresses.get("v6"):
        local.append(f"{addresses['v6']}/128")
    # Optional WARP+ license binding.
    license_note = ""
    if body.license_key.strip():
        try:
            await asyncio.to_thread(
                _http_json,
                f"https://api.cloudflareclient.com/v0a2158/reg/{reg.get('id')}/account",
                method="PUT", payload={"license": body.license_key.strip()},
                headers={"CF-Client-Version": "a-6.10-2158",
                         "Authorization": f"Bearer {reg.get('token')}"})
            license_note = "لایسنس WARP+ اعمال شد."
        except Exception as exc:  # noqa: BLE001
            license_note = f"لایسنس اعمال نشد: {exc}"
    out = await _upsert_outbound(runtime, body.name.strip() or "warp",
                                 "wireguard", {
        "server": host, "server_port": int(port or 2408),
        "private_key": priv, "peer_public_key": peer.get("public_key"),
        "local_address": local, "allowed_ips": ["0.0.0.0/0", "::/0"],
        "mtu": 1280, "keepalive": 25, "dns": ["1.1.1.1"]})
    return {**out, "account_id": reg.get("id"),
            "account_type": (reg.get("account") or {}).get("account_type"),
            "license_note_fa": license_note}


@zagros_admin_router.get("/outbound-helpers/nord/countries")
async def nord_countries(runtime=Depends(get_runtime)):
    try:
        data = await asyncio.to_thread(
            _http_json, "https://api.nordvpn.com/v1/servers/countries")
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Nord API failed: {exc}") from exc
    return {"items": [{"id": c.get("id"), "name": c.get("name"),
                       "code": c.get("code")} for c in data]}


@zagros_admin_router.get("/outbound-helpers/nord/servers")
async def nord_servers(country_id: int, runtime=Depends(get_runtime)):
    url = ("https://api.nordvpn.com/v1/servers?limit=100"
           f"&filters[country_id]={country_id}"
           "&filters[servers_technologies][identifier]=wireguard_udp")
    try:
        data = await asyncio.to_thread(_http_json, url)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Nord API failed: {exc}") from exc
    items = []
    for srv in data:
        pubkey = ""
        for tech in srv.get("technologies") or []:
            if tech.get("identifier") == "wireguard_udp":
                for meta in tech.get("metadata") or []:
                    if meta.get("name") == "public_key":
                        pubkey = meta.get("value") or ""
        if pubkey:
            items.append({"hostname": srv.get("hostname"),
                          "load": srv.get("load"),
                          "public_key": pubkey,
                          "station": srv.get("station")})
    items.sort(key=lambda x: x["load"] or 999)
    return {"items": items[:50]}


class NordBody(BaseModel):
    name: str = "nord"
    token: str = Field(min_length=10)
    hostname: str
    public_key: str


@zagros_admin_router.post("/outbound-helpers/nord/create")
async def nord_create(body: NordBody, runtime=Depends(get_runtime)):
    """NordLynx: exchange the access token for the account's WireGuard
    private key (Nord credentials API), then save the outbound."""
    auth = base64.b64encode(f"token:{body.token.strip()}".encode()).decode()
    try:
        creds = await asyncio.to_thread(
            _http_json,
            "https://api.nordvpn.com/v1/users/services/credentials",
            headers={"Authorization": f"Basic {auth}"})
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Nord credentials failed (token?): {exc}") \
            from exc
    priv = creds.get("nordlynx_private_key") or ""
    if not priv:
        raise HTTPException(502, "Nord returned no NordLynx private key; "
                                 "check the token/account plan")
    return await _upsert_outbound(runtime, body.name.strip() or "nord",
                                  "wireguard", {
        "server": body.hostname, "server_port": 51820,
        "private_key": priv, "peer_public_key": body.public_key,
        "local_address": ["10.5.0.2/32"],
        "allowed_ips": ["0.0.0.0/0", "::/0"], "mtu": 1420,
        "keepalive": 25, "dns": ["103.86.96.100"]})


@zagros_admin_router.get("/outbound-helpers/mullvad/relays")
async def mullvad_relays(country: str = "", runtime=Depends(get_runtime)):
    try:
        data = await asyncio.to_thread(
            _http_json, "https://api.mullvad.net/public/relays/wireguard/v1/")
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Mullvad API failed: {exc}") from exc
    items = []
    for c in data.get("countries") or []:
        if country and c.get("code") != country.lower():
            continue
        for city in c.get("cities") or []:
            for relay in city.get("relays") or []:
                if relay.get("active", True):
                    items.append({
                        "country": c.get("code"), "city": city.get("name"),
                        "hostname": relay.get("hostname"),
                        "ipv4": relay.get("ipv4_addr_in"),
                        "public_key": relay.get("public_key")})
    return {"items": items[:200], "total": len(items)}


class MullvadBody(BaseModel):
    name: str = "mullvad"
    account: str = Field(min_length=8)
    hostname: str
    public_key: str
    ipv4: str = ""


@zagros_admin_router.post("/outbound-helpers/mullvad/create")
async def mullvad_create(body: MullvadBody, runtime=Depends(get_runtime)):
    """Generate a keypair, register its public key on the Mullvad account
    (wg-pubkeys API returns the assigned tunnel address), save outbound."""
    priv, pub = _wg_keypair()
    try:
        resp = await asyncio.to_thread(
            _http_json, "https://api.mullvad.net/www/wg-pubkeys/add/",
            method="POST",
            form={"account": body.account.strip().replace(" ", ""),
                  "pubkey": pub})
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Mullvad key registration failed "
                                 f"(account number?): {exc}") from exc
    address = ""
    if isinstance(resp, dict):
        address = str(resp.get("ipv4_address") or resp.get("address")
                      or resp.get("raw") or "").strip()
    if not re.match(r"\d+\.\d+\.\d+\.\d+", address):
        raise HTTPException(502, f"Mullvad returned no tunnel address: "
                                 f"{str(resp)[:200]}")
    if "/" not in address:
        address += "/32"
    return await _upsert_outbound(runtime, body.name.strip() or "mullvad",
                                  "wireguard", {
        "server": body.ipv4 or body.hostname, "server_port": 51820,
        "private_key": priv, "peer_public_key": body.public_key,
        "local_address": [address], "allowed_ips": ["0.0.0.0/0", "::/0"],
        "mtu": 1420, "keepalive": 25, "dns": ["10.64.0.1"]})


class WindscribeBody(BaseModel):
    name: str = "windscribe"
    wireguard_config: str = Field(min_length=50)


@zagros_admin_router.post("/outbound-helpers/windscribe/create")
async def windscribe_create(body: WindscribeBody,
                            runtime=Depends(get_runtime)):
    """Windscribe has no public API for minting WireGuard keys without the
    account session; the supported path (their Config Generator) is to
    paste the generated WireGuard config — parsed strictly and saved."""
    from app.cores.outbounds.wireguard_profile import (
        WireGuardProfileError, parse_wireguard_profile)
    try:
        settings = parse_wireguard_profile(body.wireguard_config)
    except WireGuardProfileError as exc:
        raise HTTPException(422, str(exc)) from exc
    return await _upsert_outbound(
        runtime, body.name.strip() or "windscribe", "wireguard", settings)


# ---- Tor / Psiphon local SOCKS processes
_helper_procs: dict[str, subprocess.Popen] = {}


def _helper_status(name: str, port: int) -> dict:
    proc = _helper_procs.get(name)
    return {"name": name, "socks_port": port,
            "running": bool(proc and proc.poll() is None),
            "pid": proc.pid if proc and proc.poll() is None else None}


class TorBody(BaseModel):
    name: str = "tor"
    socks_port: int = 19050
    exit_country: str = ""


@zagros_admin_router.post("/outbound-helpers/tor/start")
async def tor_start(body: TorBody, runtime=Depends(get_runtime)):
    binary = shutil.which("tor")
    if not binary:
        raise HTTPException(501, "tor binary is not installed in this image")
    data_dir = _data_dir() / "tor"
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg = data_dir / "torrc"
    lines = [f"SocksPort 127.0.0.1:{body.socks_port}",
             f"DataDirectory {data_dir}",
             "Log notice file " + str(data_dir / "tor.log")]
    if re.fullmatch(r"[a-z]{2}", body.exit_country or ""):
        lines.append(f"ExitNodes {{{body.exit_country}}}")
        lines.append("StrictNodes 1")
    cfg.write_text("\n".join(lines) + "\n")
    proc = _helper_procs.get("tor")
    if not (proc and proc.poll() is None):
        log = open(data_dir / "tor-stdout.log", "ab")
        proc = subprocess.Popen([binary, "-f", str(cfg)], stdout=log,
                                stderr=log, start_new_session=True)
        _helper_procs["tor"] = proc
    out = await _upsert_outbound(runtime, body.name.strip() or "tor",
                                 "socks", {"server": "127.0.0.1",
                                           "server_port": body.socks_port})
    return {**out, **_helper_status("tor", body.socks_port),
            "note_fa": "Tor در حال بوت‌استرپ است؛ چند ده ثانیه طول می‌کشد "
                       "تا مدار ساخته شود."}


@zagros_admin_router.get("/outbound-helpers/tor/status")
async def tor_status(runtime=Depends(get_runtime)):
    log_tail = ""
    log = _data_dir() / "tor" / "tor.log"
    if log.exists():
        log_tail = log.read_bytes()[-2000:].decode("utf-8", "replace")
    return {**_helper_status("tor", 19050),
            "bootstrapped": "Bootstrapped 100%" in log_tail,
            "log_tail": log_tail}


def _psiphon_binary() -> Path | None:
    system = shutil.which("psiphon-tunnel-core")
    if system:
        return Path(system)
    d = _data_dir() / "psiphon"
    for candidate in (d / "psiphon-tunnel-core", d / "psiphon-tunnel-core-x86_64"):
        if candidate.exists() and os.access(candidate, os.X_OK):
            return candidate
    return None


async def _ensure_psiphon() -> Path:
    existing = _psiphon_binary()
    if existing:
        return existing
    d = _data_dir() / "psiphon"
    d.mkdir(parents=True, exist_ok=True)

    def _download() -> Path:
        rel = _http_json(
            "https://api.github.com/repos/Psiphon-Labs/"
            "psiphon-tunnel-core/releases/latest")
        asset = next((a for a in rel.get("assets") or []
                      if a.get("name") == "Psiphon-Client-Library.zip"), None)
        if asset is None:
            raise RuntimeError("no Psiphon-Client-Library.zip in latest release")
        req = urllib.request.Request(
            asset["browser_download_url"],
            headers={"User-Agent": "zagros-panel"})
        with urllib.request.urlopen(req, timeout=180) as resp:
            blob = resp.read()
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            names = [n for n in zf.namelist()
                     if "linux" in n.lower() and "x86_64" in n.lower()
                     and not n.endswith("/")]
            if not names:
                raise RuntimeError(
                    "official Psiphon client library zip contains no Linux "
                    f"x86_64 binary (entries: {zf.namelist()[:20]})")
            data = zf.read(names[0])
        dest = d / "psiphon-tunnel-core"
        dest.write_bytes(data)
        dest.chmod(0o755)
        return dest

    return await asyncio.to_thread(_download)


class PsiphonBody(BaseModel):
    name: str = "psiphon"
    socks_port: int = 19051
    region: str = ""  # egress region code, empty = fastest
    # Psiphon network values are issued by Psiphon Inc. (upstream config
    # placeholders); without them the core runs but cannot fetch servers.
    propagation_channel_id: str = ""
    sponsor_id: str = ""
    remote_server_list_url: str = ""
    remote_server_list_signature_public_key: str = ""


@zagros_admin_router.post("/outbound-helpers/psiphon/start")
async def psiphon_start(body: PsiphonBody, runtime=Depends(get_runtime)):
    try:
        binary = await _ensure_psiphon()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Psiphon binary unavailable: {exc}") from exc
    d = _data_dir() / "psiphon"
    config = {
        "LocalSocksProxyPort": body.socks_port,
        "LocalHttpProxyPort": body.socks_port + 100,
        "EgressRegion": body.region.upper() if body.region else "",
        "PropagationChannelId": body.propagation_channel_id
        or "FFFFFFFFFFFFFFFF",
        "SponsorId": body.sponsor_id or "FFFFFFFFFFFFFFFF",
        "RemoteServerListUrl": body.remote_server_list_url,
        "RemoteServerListSignaturePublicKey":
            body.remote_server_list_signature_public_key,
        "DataRootDirectory": str(d),
    }
    cfg_path = d / "psiphon.config"
    cfg_path.write_text(json.dumps(config))
    proc = _helper_procs.get("psiphon")
    if not (proc and proc.poll() is None):
        log = open(d / "psiphon.log", "ab")
        proc = subprocess.Popen([str(binary), "-config", str(cfg_path)],
                                stdout=log, stderr=log,
                                start_new_session=True, cwd=str(d))
        _helper_procs["psiphon"] = proc
    out = await _upsert_outbound(runtime, body.name.strip() or "psiphon",
                                 "socks", {"server": "127.0.0.1",
                                           "server_port": body.socks_port})
    return {**out, **_helper_status("psiphon", body.socks_port),
            "network_configured": bool(body.remote_server_list_url),
            "note_fa": "" if body.remote_server_list_url else
            "هسته Psiphon اجرا شد، اما برای گرفتن فهرست سرورها مقادیر شبکه "
            "Psiphon (کانال/اسپانسر/آدرس فهرست سرور و کلید امضا) لازم است که "
            "Psiphon Inc. صادر می‌کند؛ بدون آن‌ها تونل ساخته نمی‌شود."}


@zagros_admin_router.post("/outbound-helpers/{helper}/stop")
async def helper_stop(helper: str, runtime=Depends(get_runtime)):
    proc = _helper_procs.pop(helper, None)
    stopped = False
    if proc and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:  # noqa: BLE001
            proc.terminate()
        stopped = True
    return {"ok": True, "helper": helper, "stopped": stopped}


# ---------------------------------------------------- outbound subscriptions
class OutSubBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    url: str = Field(min_length=8)
    refresh_hours: int = 12
    prefix: str = ""


def _parse_outsub_payload(text: str) -> list[str]:
    text = text.strip()
    links = [ln.strip() for ln in text.splitlines()
             if "://" in ln and not ln.startswith("#")]
    if links:
        return links
    # base64 subscription body
    try:
        decoded = base64.b64decode(text + "=" * (-len(text) % 4)).decode(
            "utf-8", "replace")
        return [ln.strip() for ln in decoded.splitlines() if "://" in ln]
    except Exception:  # noqa: BLE001
        return []


async def _refresh_outsub(runtime, sub: dict) -> dict:
    def _fetch() -> str:
        req = urllib.request.Request(
            sub["url"], headers={"User-Agent": "zagros-panel"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read().decode("utf-8", "replace")
    text = await asyncio.to_thread(_fetch)
    links = _parse_outsub_payload(text)
    from app.cores.outbounds.model import Outbound
    from app.platform.admin_api import _load_outbounds, _save_outbounds
    from app.utils.shareurl import ShareURLError, parse_share_url
    prefix = (sub.get("prefix") or sub["name"]).strip()
    prefix = re.sub(r"[^A-Za-z0-9\-_.]", "-", prefix)[:24] or "sub"
    created, skipped = [], []
    new_outbounds = []
    for i, link in enumerate(links[:100]):
        try:
            parsed = parse_share_url(link)
        except ShareURLError as exc:
            skipped.append({"link": link[:60], "error": str(exc)})
            continue
        name = f"{prefix}-{i + 1}"
        try:
            new_outbounds.append(Outbound(
                name=name, kind=parsed.kind, settings=parsed.settings))
            created.append(name)
        except Exception as exc:  # noqa: BLE001
            skipped.append({"link": link[:60], "error": str(exc)})
    await capture_snapshot(runtime, "outbounds",
                           f"before outsub refresh {sub['name']}")
    existing = [o for o in await _load_outbounds(runtime)
                if not o.name.startswith(prefix + "-")]
    await _save_outbounds(runtime, [*existing, *new_outbounds])
    sub["last_refresh"] = _now()
    sub["last_count"] = len(created)
    sub["last_skipped"] = len(skipped)
    return {"created": created, "skipped": skipped[:20],
            "total_links": len(links)}


@zagros_admin_router.get("/outbound-subscriptions")
async def outsubs_list(runtime=Depends(get_runtime)):
    subs = await _kv_list(runtime, _OUTSUB_KEY)
    # Opportunistic auto-refresh for due subscriptions.
    for sub in subs:
        last = sub.get("last_refresh")
        due = True
        if last:
            try:
                age = datetime.now(timezone.utc) - datetime.fromisoformat(last)
                due = age.total_seconds() > int(
                    sub.get("refresh_hours") or 12) * 3600
            except ValueError:
                due = True
        if due and sub.get("enabled", True):
            try:
                await _refresh_outsub(runtime, sub)
            except Exception as exc:  # noqa: BLE001
                sub["last_error"] = str(exc)[:300]
    await runtime.kv.set_value(_OUTSUB_KEY, subs)
    return {"items": subs}


@zagros_admin_router.post("/outbound-subscriptions")
async def outsub_create(body: OutSubBody, runtime=Depends(get_runtime)):
    if not body.url.startswith(("http://", "https://")):
        raise HTTPException(422, "url must be http(s)")
    await capture_snapshot(runtime, "outbound_subscriptions",
                           "before outsub create")
    subs = await _kv_list(runtime, _OUTSUB_KEY)
    sub = {"id": secrets.token_hex(6), **body.model_dump(),
           "enabled": True, "last_refresh": None, "last_count": 0}
    subs.append(sub)
    await runtime.kv.set_value(_OUTSUB_KEY, subs)
    try:
        result = await _refresh_outsub(runtime, sub)
        await runtime.kv.set_value(_OUTSUB_KEY, subs)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"subscription fetch/parse failed: {exc}") \
            from exc
    return {"item": sub, **result}


@zagros_admin_router.post("/outbound-subscriptions/{sub_id}/refresh")
async def outsub_refresh(sub_id: str, runtime=Depends(get_runtime)):
    subs = await _kv_list(runtime, _OUTSUB_KEY)
    sub = next((s for s in subs if s.get("id") == sub_id), None)
    if sub is None:
        raise HTTPException(404, "subscription not found")
    try:
        result = await _refresh_outsub(runtime, sub)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"refresh failed: {exc}") from exc
    await runtime.kv.set_value(_OUTSUB_KEY, subs)
    return {"item": sub, **result}


@zagros_admin_router.delete("/outbound-subscriptions/{sub_id}")
async def outsub_delete(sub_id: str, runtime=Depends(get_runtime)):
    await capture_snapshot(runtime, "outbound_subscriptions",
                           "before outsub delete")
    subs = [s for s in await _kv_list(runtime, _OUTSUB_KEY)
            if s.get("id") != sub_id]
    await runtime.kv.set_value(_OUTSUB_KEY, subs)
    return {"ok": True, "remaining": len(subs)}
