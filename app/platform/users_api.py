"""Block B — the Rebecca Clients API (dashboard surface).

The dashboard's Clients section speaks Rebecca's contract (spec:
REBECCA-CLIENTS-SPEC.md; landings: SEAM-MAP §2). Everything here is a
management-layer projection over the preserved Zagros engine:

* writes go through ``app.db.crud`` (create/update funnels, the §2.5
  delete funnel, Block A's ``set_user_service``) and across the bridge
  via ``provisioning.sync_user`` — the same end states the legacy API,
  the bots and the app API reach (B-11 parity);
* reads project Rebecca's shapes: the speed pair collapses to the
  symmetric ``speed_limit_kbps`` projection (C-2, read-only), lifetime
  is the derived property (C-11), subscription URLs use the STORED
  token (§1 M1 — stable across reads), and a key-managed user also
  carries ``key_subscription_url`` (C-3).

Ownership follows the platform contract (§1 H1): a non-sudo admin sees
only their own users; a foreign username is a 404, never a 403 leak.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request
from sqlalchemy import func, or_

from app.db import GetDB, crud
from app.db.models import LabelGroup, User, UserTag
from app.models.user import (
    REBECCA_USERNAME_REGEXP,
    UserCreate,
    UserModify,
    UserResponse,
    UserStatus,
    effective_status,
)
from app.platform import credentials as creds
from app.platform import services as svc
from app.platform.routers import _current_admin, get_runtime, zagros_admin_router
from app.utils import job_loop
from app.utils.online import ONLINE_WINDOW_SECONDS

# Rebecca's verbatim validation texts (validation.go).
USERNAME_MESSAGE = ("Username only can be 3 to 32 characters and contain "
                    "a-z, 0-9, underscores, hyphens, dots, or @.")
MANUAL_INBOUND_MESSAGE = (
    "Manual inbound selection was removed in v0.2.0. Assign a service to "
    "the user, or use the service inbound tag setservice-<id> for legacy "
    "clients.")
NEXT_PLAN_MESSAGE = "next_plan was removed in v0.2.0; use next_plans instead."
TRAFFIC_HIDDEN_MESSAGE = "Viewing user traffic is disabled."
ON_HOLD_DURATION_MESSAGE = \
    "User cannot be on hold without a valid on_hold_expire_duration."
ON_HOLD_EXPIRE_MESSAGE = "User cannot be on hold with specified expire."

_AUTO_SERVICE_RE = re.compile(r"^setservice-(\d+)$", re.IGNORECASE)
_SUB_FORMATS = ("raw", "clash", "sing-box", "clash-meta", "outline",
                "shadowrocket", "streisand", "happ", "hiddify", "v2rayng",
                "v2ray-json", "base64-links")


# --------------------------------------------------------------------- #
# caller / ownership
# --------------------------------------------------------------------- #

def _caller() -> Any:
    admin = _current_admin.get()
    if admin is None:
        raise HTTPException(403, "You're not allowed")
    return admin


def _caller_row(db, caller):
    row = crud.get_admin(db, caller.username)
    if row is None:
        raise HTTPException(403, "You're not allowed")
    return row


def _owned_user(db, caller, username: str) -> User:
    """The platform ownership contract: foreign or missing = 404."""
    user = crud.get_user(db, username)
    if user is None:
        raise HTTPException(404, "User not found")
    if not caller.is_sudo and (
            user.admin is None or user.admin.username != caller.username):
        raise HTTPException(404, "User not found")
    return user


# --------------------------------------------------------------------- #
# traffic visibility (§1.6 show_user_traffic)
# --------------------------------------------------------------------- #

def _runtime():
    return svc.platform_runtime()


def _traffic_gate(caller_row) -> None:
    """List-level gate: an admin whose every service link hides traffic
    may not read the list at all (Rebecca's verbatim refusal)."""
    if caller_row is None or getattr(caller_row, "is_sudo", False):
        return
    runtime = _runtime()
    if runtime is None:
        return
    sf = runtime.session_factory
    links = [svc.get_link(sf, caller_row.id, service_id)
             for service_id in svc.admin_service_ids(sf, caller_row.id)]
    links = [link for link in links if link is not None]
    if links and all(not link.get("show_user_traffic", True)
                      for link in links):
        raise HTTPException(403, TRAFFIC_HIDDEN_MESSAGE)


def _user_traffic_visible(user) -> bool:
    if user.service_id is None or user.admin_id is None:
        return True
    runtime = _runtime()
    if runtime is None:
        return True
    link = svc.get_link(runtime.session_factory, user.admin_id,
                        user.service_id)
    if link is None:
        return True
    return bool(link.get("show_user_traffic", True))


# --------------------------------------------------------------------- #
# online state (mirrors admin_api.users_online_states' evidence rules)
# --------------------------------------------------------------------- #

def _online_usernames() -> set[str]:
    """Usernames with live presence evidence: the multi-core collect
    snapshot's ids, or a legacy ``online_at`` touched within the online window.
    Absence of evidence is never fabricated into presence here — this
    set only ever contains positively-seen users."""
    online: set[str] = set()
    runtime = _runtime()
    pid_map: dict[int, str] = {}
    snapshot: dict = {}
    if runtime is not None:
        try:
            snapshot = job_loop.run(
                runtime.kv.get_value("online.last_collect")) or {}
        except Exception:  # noqa: BLE001
            snapshot = {}
        try:
            # Resolve ONLY the snapshot's ids (was: load up to 100k
            # platform users on every list call to map a handful).
            wanted = [int(p) for p in
                      (snapshot.get("online_user_ids") or [])]
            if wanted:
                from sqlalchemy import select

                from app.persistence.models import UserModel

                with runtime.session_factory() as s:
                    pid_map = {row.id: row.username for row in s.execute(
                        select(UserModel).where(
                            UserModel.id.in_(wanted))).scalars()}
        except Exception:  # noqa: BLE001
            pid_map = {}
    now = datetime.now(timezone.utc)
    # A snapshot older than two collect cycles is stale evidence (the
    # collect pass stalled) — it must not pin users online forever.
    snap_ts = snapshot.get("ts")
    snap_fresh = snap_ts is None or \
        now.timestamp() - float(snap_ts) <= 2 * ONLINE_WINDOW_SECONDS
    for pid in (snapshot.get("online_user_ids") or []) if snap_fresh else []:
        if pid in pid_map:
            online.add(pid_map[pid])
    # Only rows inside the window can be online — filter in SQL instead
    # of loading every username/online_at on every list call.
    cutoff = (now - timedelta(seconds=ONLINE_WINDOW_SECONDS)) \
        .replace(tzinfo=None)
    with GetDB() as db:
        rows = db.query(User.username, User.online_at).filter(
            User.online_at.isnot(None), User.online_at >= cutoff).all()
    for username, online_at in rows:
        if not online_at:
            continue
        seen = online_at.replace(tzinfo=timezone.utc) \
            if online_at.tzinfo is None else online_at
        if (now - seen).total_seconds() <= ONLINE_WINDOW_SECONDS:
            online.add(username)
    return online


# --------------------------------------------------------------------- #
# payload builders (spec §2.2 / §3.8)
# --------------------------------------------------------------------- #

def _speed_kbps(user) -> int:
    """C-2 read projection: the Mbps pair is truth; the symmetric kbps
    figure is max(pair) x 1000. Reading NEVER mutates the pair."""
    pair = [v or 0 for v in (user.download_limit_mbps,
                             user.upload_limit_mbps)]
    return int(max(pair) * 1000) if pair else 0


def _flow_of(user) -> str:
    try:
        resp = UserResponse.model_validate(user)
        return resp.flow or ""
    except Exception:  # noqa: BLE001
        return ""


def _service_name(service_id) -> str | None:
    if service_id is None:
        return None
    runtime = _runtime()
    if runtime is None:
        return None
    service = svc.get_service(runtime.session_factory, service_id)
    return None if service is None else service.get("name")


def _service_host_orders(user) -> dict:
    if user.service_id is None:
        return {}
    runtime = _runtime()
    if runtime is None:
        return {}
    hosts = svc.service_rhosts(runtime.session_factory, user.service_id)
    return {str(user.service_id): {str(h["rhost"]["id"]): h.get("sort", 0)
                                   for h in hosts}}


def _subscription_urls(user, resp: UserResponse) -> tuple[str, dict, str | None]:
    from app.platform import subscription_links
    from app.utils.jwt import (create_key_subscription_token,
                               create_subscription_token)

    url = resp.subscription_url or ""
    urls: dict[str, str] = {}
    if url:
        # Per-format URLs ride the same token; the format is selected by
        # the sub generators at fetch time (?format= / client UA).
        for fmt in _SUB_FORMATS:
            urls[fmt] = url
    key_url = None
    if getattr(user, "credential_key", None):
        key_token = create_key_subscription_token(
            user.username, user.credential_key)
        key_url = subscription_links.subscription_url(key_token)
    return url, urls, key_url


def _link_data(user) -> list[dict]:
    out = []
    for proxy in user.proxies or []:
        settings = proxy.settings or {}
        password = settings.get("password")
        out.append({
            "uuid": settings.get("id"),
            "password": password,
            "password_b64": None,
            "protocol": proxy.type.value
            if hasattr(proxy.type, "value") else str(proxy.type),
        })
    return out


def _next_plans_payload(user) -> list[dict]:
    return [{
        "id": p.id,
        "user_id": user.id,
        "data_limit": p.data_limit,
        "expire": p.expire,
        "add_remaining_traffic": bool(p.add_remaining_traffic),
        "fire_on_either": bool(p.fire_on_either),
        "increase_data_limit": bool(p.increase_data_limit),
        "start_on_first_connect": bool(p.start_on_first_connect),
        "trigger_on": p.trigger_on or "either",
        "position": p.position or 0,
    } for p in (user.next_plans or [])]


def portal_links(usernames: list[str], runtime=None) -> dict[str, list[str]]:
    """Share-links per username from the SAME builder the subscription
    uses (``runtime.portal.build_links``).

    Item 6: ``links[]`` in the user API was empty while the subscription
    worked — the payload only carried the legacy xray-only
    ``UserResponse.links``, which is empty for service users whose
    grants live in the platform layer (and never knew the other 14
    cores). The admin surface bypasses the application-login mode gate:
    that quarantine guards subscriber delivery, not the operator who
    already sees the raw credentials in the detail payload. Best-effort:
    no runtime / a broken core yields the legacy links, never a 500.
    """
    runtime = runtime if runtime is not None else _runtime()
    if runtime is None or not usernames:
        return {}
    import asyncio

    # One batched username->id lookup for the page (was one query per
    # user before build_links even started).
    id_by_name: dict[str, int] | None = None
    try:
        from sqlalchemy import select

        from app.persistence.models import UserModel

        with runtime.session_factory() as s:
            id_by_name = {row.username: row.id for row in s.execute(
                select(UserModel).where(
                    UserModel.username.in_(usernames))).scalars()}
    except Exception:  # noqa: BLE001 — fall back to per-user lookup
        id_by_name = None

    async def _one(username: str) -> tuple[str, list[str]]:
        try:
            uid = id_by_name.get(username) if id_by_name is not None else None
            if uid is None and id_by_name is None:
                row = await asyncio.to_thread(
                    runtime.users.get_user_by_username, username)
                uid = None if row is None else row.id
            if uid is None:
                return username, []
            built = await runtime.portal.build_links(
                uid, bypass_mode_gate=True)
            links, _notes = built if built is not None else ([], [])
            return username, list(links)
        except Exception:  # noqa: BLE001 — links must never break the list
            return username, []

    async def _all() -> dict[str, list[str]]:
        sem = asyncio.Semaphore(8)

        async def _bounded(name: str):
            async with sem:
                return await _one(name)

        return dict(await asyncio.gather(
            *(_bounded(name) for name in usernames)))

    try:
        return job_loop.run(_all())
    except Exception:  # noqa: BLE001
        return {}


_UNSET = object()


def user_payload(user, *, detail: bool = False,
                 online: set[str] | None = None,
                 links: list[str] | None = None,
                 service_name=_UNSET, host_orders=_UNSET,
                 traffic_visible=_UNSET) -> dict:
    """One user in Rebecca's shape (list item; detail adds the dialog
    fields). Traffic fields zero out when the owner's service link
    hides traffic (§1.6). List callers pass the three precomputed
    page-batched values; detail paths leave them unset and pay the
    single-row reads as before."""
    visible = (_user_traffic_visible(user)
               if traffic_visible is _UNSET else traffic_visible)
    if links is None:
        links = portal_links([user.username]).get(user.username) or None
    resp = UserResponse.model_validate(user)
    sub_url, sub_urls, key_url = _subscription_urls(user, resp)
    used = int(user.used_traffic or 0) if visible else 0
    lifetime = int(user.lifetime_used_traffic or 0) if visible else 0
    data_limit = user.data_limit
    remaining = None
    if data_limit:
        remaining = max(int(data_limit) - used, 0)
    status = effective_status(user)
    payload: dict[str, Any] = {
        "id": user.id,
        "username": user.username,
        "status": status,
        "used_traffic": used,
        "lifetime_used_traffic": lifetime,
        "data_limit": data_limit,
        "remaining_traffic": remaining,
        "data_limit_reset_strategy": (user.data_limit_reset_strategy.value
                                      if user.data_limit_reset_strategy
                                      else "no_reset"),
        "expire": user.expire,
        "created_at": user.created_at.isoformat()
        if user.created_at else None,
        "admin_username": user.admin.username if user.admin else None,
        "admin": ({"id": user.admin.id, "username": user.admin.username}
                  if user.admin else None),
        "service_id": user.service_id,
        "service_name": (_service_name(user.service_id)
                         if service_name is _UNSET else service_name),
        "service": None,
        "group_id": user.group_id,
        "group": user.group,
        "tags": list(user.tags or []),
        "note": user.note,
        "telegram_id": user.telegram_id,
        "contact_number": user.contact_number,
        "online_at": user.online_at.isoformat() if user.online_at else None,
        "last_online": user.online_at.isoformat() if user.online_at else None,
        "is_online": (user.username in online) if online is not None
        else None,
        "upload_speed": 0,
        "download_speed": 0,
        "speed_limit_kbps": _speed_kbps(user) if visible else 0,
        "ip_limit": (user.ip_limit or 0),
        "device_limit": (user.device_limit or 0),
        # Portal links (all cores, same as the subscription) win; the
        # legacy xray-only list is the fallback when the platform layer
        # is absent. ``links=None`` = not precomputed (detail paths).
        "links": (links if links else resp.links) or [],
        "link_data": _link_data(user),
        "subscription_url": sub_url,
        "subscription_urls": sub_urls,
        "key_subscription_url": key_url,
        "service_host_orders": (_service_host_orders(user)
                                if host_orders is _UNSET else host_orders),
        "next_plans": _next_plans_payload(user),
        "sub_updated_at": user.sub_updated_at.isoformat()
        if user.sub_updated_at else None,
        "sub_last_user_agent": user.sub_last_user_agent,
        "on_hold_expire_duration": user.on_hold_expire_duration,
        "on_hold_timeout": (user.on_hold_timeout.isoformat()
                            if user.on_hold_timeout else None),
        "auto_delete_in_days": user.auto_delete_in_days,
        "credential_key": user.credential_key,
        "flow": _flow_of(user),
    }
    if user.service_id is not None:
        payload["service"] = {"id": user.service_id,
                              "name": payload["service_name"]}
    if detail:
        payload["inbounds"] = {}
        payload["proxies"] = {
            (p.type.value if hasattr(p.type, "value") else str(p.type)):
            (p.settings or {})
            for p in (user.proxies or [])}
        payload["excluded_inbounds"] = {}
        payload["core_access"] = {}
        payload["template_id"] = user.template_id
    return payload


# --------------------------------------------------------------------- #
# list engine (spec §3.8) — shared by /users and the A-7 service list
# --------------------------------------------------------------------- #

_ADVANCED_FILTERS = ("top_speed", "online", "offline", "sub_not_updated",
                     "sub_never_updated", "limit", "unlimited", "finished",
                     "expired", "limited", "disabled", "on_hold")

_SORT_FIELDS = {
    "username": User.username,
    "id": User.id,
    "status": User.status,
    "used_traffic": User.used_traffic,
    "expire": User.expire,
    "online": User.online_at,
    "last_connection": User.online_at,
    "created_at": User.created_at,
    "service": User.service_id,
}


def _parse_sort(sort_params: list[str]) -> list:
    order = []
    for raw in sort_params or []:
        for piece in str(raw).split(","):
            piece = piece.strip()
            if not piece:
                continue
            desc = piece.startswith("-")
            name = piece.lstrip("+-").strip()
            if name == "remaining_traffic":
                col = (User.data_limit - User.used_traffic)
                order.append(col.desc().nullslast() if desc
                             else col.asc().nullslast())
            elif name == "lifetime_used_traffic":
                col = (func.coalesce(User.reseted_usage, 0)
                       + User.used_traffic)
                order.append(col.desc() if desc else col.asc())
            elif name == "admin":
                order.append(User.admin_id.desc() if desc
                             else User.admin_id.asc())
            elif name in _SORT_FIELDS:
                col = _SORT_FIELDS[name]
                order.append(col.desc() if desc else col.asc())
    if not order:
        order = [User.created_at.desc()]
    return order


def list_users_payload(db, caller, q: dict, *,
                       forced_service_id: int | None = None) -> dict:
    """Rebecca's list contract. ``q`` carries the raw query params
    (lists for repeated params). Caller scoping: non-sudo sees own
    users only; the admin[] filter is a privileged extra."""
    caller_row = _caller_row(db, caller)
    _traffic_gate(caller_row)

    query = db.query(User)
    if not caller.is_sudo:
        query = query.filter(User.admin_id == caller_row.id)
    admin_filter = [a for a in (q.get("admin") or []) if a]
    if admin_filter and caller.is_sudo:
        from app.db.models import Admin as LegacyAdmin

        admin_ids = [row.id for row in db.query(LegacyAdmin).filter(
            LegacyAdmin.username.in_(admin_filter)).all()]
        query = query.filter(User.admin_id.in_(admin_ids))

    status = q.get("status")
    if status:
        query = query.filter(User.status == status)
    else:
        # Deleted users surface only on an explicit status=deleted ask.
        query = query.filter(User.status != UserStatus.deleted)

    service_id = forced_service_id
    if service_id is None and q.get("service_id") not in (None, ""):
        service_id = int(q["service_id"])
    if service_id is not None:
        query = query.filter(User.service_id == service_id)

    group_ids = [int(g) for g in (q.get("group_ids") or [])]
    if group_ids:
        clauses = []
        if -1 in group_ids:
            clauses.append(User.group_id.is_(None))
        real = [g for g in group_ids if g != -1]
        if real:
            clauses.append(User.group_id.in_(real))
        query = query.filter(or_(*clauses))

    tags = [t for t in (q.get("tags") or []) if t]
    if tags:
        if q.get("tag_match_all"):
            for tag in tags:
                query = query.filter(User.id.in_(
                    db.query(UserTag.user_id).filter(UserTag.tag == tag)))
        else:
            query = query.filter(User.id.in_(
                db.query(UserTag.user_id).filter(UserTag.tag.in_(tags))))

    usernames = [u for u in (q.get("username") or []) if u]
    if usernames:
        query = query.filter(User.username.in_(usernames))

    online = _online_usernames()
    now = datetime.utcnow()
    day_ago = now - timedelta(hours=24)
    advanced = [a for a in (q.get("advanced_filters") or [])
                if a in _ADVANCED_FILTERS]
    for adv in advanced:
        if adv == "online":
            query = query.filter(User.username.in_(online or {""}))
        elif adv == "offline":
            query = query.filter(or_(User.online_at.is_(None),
                                     User.online_at < day_ago))
        elif adv == "sub_not_updated":
            query = query.filter(User.sub_updated_at.isnot(None),
                                 User.sub_updated_at < day_ago)
        elif adv == "sub_never_updated":
            query = query.filter(User.sub_updated_at.is_(None))
        elif adv == "limit":
            query = query.filter(User.data_limit.isnot(None),
                                 User.data_limit > 0)
        elif adv == "unlimited":
            query = query.filter(or_(User.data_limit.is_(None),
                                     User.data_limit == 0))
        elif adv == "finished":
            query = query.filter(User.status.in_(
                [UserStatus.limited, UserStatus.expired]))
        elif adv in ("expired", "limited", "disabled", "on_hold"):
            query = query.filter(User.status == adv)
        # top_speed: ordering hint only — Zagros keeps no per-user live
        # speed series, so speeds report 0 and the filter is a no-op.

    search = (q.get("search") or "").strip()
    # Speed pass: aggregates + paging in SQL. The old path loaded EVERY
    # matching user twice (rows_all + ordered) and sliced in Python;
    # at 200 users that was 281 queries / ~160 ms for a 25-row page.
    # Default search is a case-insensitive substring — usernames are
    # ASCII by validation, so lower()+contains is exact. match_case /
    # match_whole_word keep the Python filter over the filtered set.
    python_search = bool(search and (q.get("match_case")
                                     or q.get("match_whole_word")))
    if search and not python_search:
        query = query.filter(func.lower(User.username).contains(
            search.lower(), autoescape=True))
    if python_search:
        rows_all = query.all()
        if q.get("match_case"):
            rows_all = [u for u in rows_all if search in u.username]
        else:
            rows_all = [u for u in rows_all
                        if u.username.lower() == search.lower()]
        total = len(rows_all)
        usage_total = sum(int(u.used_traffic or 0) for u in rows_all)
        online_total = sum(1 for u in rows_all if u.username in online)
        keep_ids = [u.id for u in rows_all]
    else:
        agg = query.with_entities(
            func.count(User.id),
            func.coalesce(func.sum(User.used_traffic), 0)).one()
        total, usage_total = int(agg[0]), int(agg[1])
        online_total = int(query.filter(
            User.username.in_(online)).count()) if online else 0
        keep_ids = None

    # Aggregates are computed over the caller's whole scope (not the
    # filtered page): Rebecca's overview band describes the population.
    scope = db.query(User)
    if not caller.is_sudo:
        scope = scope.filter(User.admin_id == caller_row.id)
    scope = scope.filter(User.status != UserStatus.deleted)
    breakdown: dict[str, int] = {}
    for status_value, count in scope.with_entities(
            User.status, func.count(User.id)).group_by(User.status).all():
        key = status_value.value if hasattr(status_value, "value") \
            else str(status_value)
        breakdown[key] = count
    active_total = breakdown.get("active", 0)

    order = _parse_sort(q.get("sort") or [])
    offset = int(q.get("offset") or 0)
    limit = int(q.get("limit") or 50)
    from sqlalchemy.orm import selectinload

    from app.db.models import Proxy

    page_query = query
    if keep_ids is not None:
        page_query = page_query.filter(User.id.in_(keep_ids or [-1]))
    page_query = page_query.options(
        selectinload(User.proxies).selectinload(Proxy.excluded_inbounds),
        selectinload(User.usage_logs),
        selectinload(User.next_plans),
        selectinload(User.admin),
        selectinload(User.label_group),
        selectinload(User.tag_rows),
    ).order_by(*order).offset(offset)
    if limit > 0:
        page_query = page_query.limit(limit)
    page = page_query.all()

    page_links = portal_links([u.username for u in page])
    # Page-batched service projections (was 3 queries per user).
    runtime = _runtime()
    names: dict[int, str] = {}
    orders: dict[int, dict] = {}
    visibility: dict[tuple[int, int], bool] = {}
    if runtime is not None and page:
        sf = runtime.session_factory
        sids = [u.service_id for u in page if u.service_id is not None]
        try:
            names = svc.service_names(sf, sids)
            orders = svc.service_host_orders(sf, sids)
            visibility = svc.traffic_visibility(
                sf, [(u.admin_id, u.service_id) for u in page
                     if u.service_id is not None and u.admin_id is not None])
        except Exception:  # noqa: BLE001 — fall back to per-user reads
            names, orders, visibility = {}, {}, {}
            runtime = None
    return {
        "users": [user_payload(
            u, online=online,
            links=page_links.get(u.username, []),
            service_name=(names.get(u.service_id)
                          if runtime is not None else _UNSET),
            host_orders=({str(u.service_id): orders.get(u.service_id, {})}
                         if runtime is not None and u.service_id is not None
                         else ({} if runtime is not None else _UNSET)),
            traffic_visible=(
                visibility.get((u.admin_id, u.service_id), True)
                if runtime is not None else _UNSET),
        ) for u in page],
        "total": total,
        "active_total": active_total,
        "users_limit": caller_row.max_users,
        "status_breakdown": breakdown,
        "usage_total": usage_total,
        "online_total": online_total,
        "link_templates": {},
    }


# --------------------------------------------------------------------- #
# write-path helpers
# --------------------------------------------------------------------- #

def _validate_username(username: Any) -> str:
    username = (username or "").strip() \
        if isinstance(username, str) else ""
    if not (3 <= len(username) <= 32) \
            or not REBECCA_USERNAME_REGEXP.match(username):
        raise HTTPException(422, USERNAME_MESSAGE)
    return username


def _detect_service(inbounds: Any) -> int | None:
    """Rebecca's inbound rule: manual selection is gone; a lone
    ``setservice-<id>`` tag assigns the service (S-6)."""
    tags: list[str] = []
    if isinstance(inbounds, dict):
        for values in inbounds.values():
            if isinstance(values, list):
                tags.extend(str(t).strip() for t in values if str(t).strip())
    if not tags:
        return None
    auto = [t for t in tags if _AUTO_SERVICE_RE.match(t)]
    if len(auto) > 1:
        raise HTTPException(422, "Only one service inbound can be "
                                 "selected at a time.")
    if auto:
        if len(tags) != 1:
            raise HTTPException(
                422, "Service inbound must be selected alone without any "
                     "additional inbounds.")
        return int(_AUTO_SERVICE_RE.match(auto[0]).group(1))
    raise HTTPException(422, MANUAL_INBOUND_MESSAGE)


def _validate_on_hold(status: str | None, duration, expire) -> None:
    if status != "on_hold":
        return
    if not duration or int(duration) <= 0:
        raise HTTPException(422, ON_HOLD_DURATION_MESSAGE)
    if expire:
        raise HTTPException(422, ON_HOLD_EXPIRE_MESSAGE)


def _normalize_key(value) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    try:
        return creds.normalize_credential_key(value)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


def _materialized_proxies(key: str, username: str,
                          requested: dict | None) -> dict:
    """Proxies for a key-managed user: requested protocols materialize
    from the key (derived credential on top of the requested settings);
    no request = the four Xray-family protocols with defaults."""
    proxies: dict[str, dict] = {}
    if requested:
        for protocol, settings in requested.items():
            protocol = str(protocol).lower()
            if protocol in creds.XRAY_FAMILY:
                proxies[protocol] = creds.materialize_settings(
                    key, username, protocol,
                    settings if isinstance(settings, dict) else {})
            elif isinstance(settings, dict):
                proxies[protocol] = settings
    if not proxies:
        for protocol in creds.XRAY_FAMILY:
            proxies[protocol] = creds.materialize_settings(
                key, username, protocol)
    return proxies


def _rollback_create(db, dbuser) -> None:
    """A failed create is purged (§2.5 step 5), never funnel-deleted:
    the user was never announced, so no credit and no tombstone."""
    try:
        crud.purge_user(db, dbuser)
    except Exception:  # noqa: BLE001
        db.rollback()


def _bridge(dbuser, grants) -> None:
    runtime = _runtime()
    if runtime is None:
        return
    from app.platform import provisioning

    job_loop.run(provisioning.sync_user(runtime, dbuser, grants))


def _default_grants():
    runtime = _runtime()
    if runtime is None:
        return None
    from app.platform import api_defaults

    try:
        return job_loop.run(api_defaults.default_core_access(runtime))
    except Exception:  # noqa: BLE001
        return None


def _xray_apply(dbuser, op: str) -> None:
    try:
        from app import xray
        from app.platform import provisioning

        # A disabled/expired/limited user must leave the live core:
        # update_user re-ADDs on every active inbound regardless of
        # status, so a plain status=disabled edit used to keep the
        # user connectable until the next core restart (item 8 live
        # proof: suspended Hysteria user handshook again). on_hold
        # users stay live by design (include_db_users carries them;
        # first connect activates), mirroring push_legacy_xray_user.
        status = getattr(getattr(dbuser, "status", None), "value",
                         getattr(dbuser, "status", None))
        on_hold_live = (
            status == "on_hold"
            and not bool(getattr(dbuser, "admin_limit_disabled", False))
            and getattr(dbuser, "service_limit_disabled_at", None) is None
        )
        if op != "remove" and not (
                provisioning.account_enabled(dbuser) or on_hold_live):
            xray.operations.remove_user(dbuser)
            return
        fn = {"add": xray.operations.add_user,
              "update": xray.operations.update_user,
              "remove": xray.operations.remove_user}[op]
        fn(dbuser)
    except Exception:  # noqa: BLE001 — xray core may be absent (tests)
        pass


def _parse_on_hold_timeout(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(422, "Invalid on_hold_timeout format")


def _common_fields(body: dict) -> dict:
    """Body fields shared by create/modify, Rebecca-named."""
    fields: dict[str, Any] = {}
    if "data_limit" in body:
        fields["data_limit"] = body.get("data_limit")
    if "data_limit_reset_strategy" in body:
        fields["data_limit_reset_strategy"] = \
            body.get("data_limit_reset_strategy") or "no_reset"
    if "expire" in body:
        fields["expire"] = body.get("expire")
    if "note" in body:
        note = body.get("note")
        if note is not None and len(str(note)) > 500:
            raise HTTPException(
                422, "User's note can be a maximum of 500 character")
        fields["note"] = note
    if "ip_limit" in body:
        value = body.get("ip_limit")
        fields["ip_limit"] = max(int(value), 0) if value is not None else None
    if "device_limit" in body:
        value = body.get("device_limit")
        fields["device_limit"] = (max(int(value), 0)
                                  if value is not None else None)
    if "speed_limit_kbps" in body:
        value = body.get("speed_limit_kbps")
        if value is not None and not (0 <= int(value) <= 1_000_000_000):
            raise HTTPException(
                422, "Speed limit must be between 0 and 1000000000 Kbps")
        fields["speed_limit_kbps"] = value
    if "on_hold_expire_duration" in body:
        fields["on_hold_expire_duration"] = \
            body.get("on_hold_expire_duration")
    if "on_hold_timeout" in body:
        fields["on_hold_timeout"] = _parse_on_hold_timeout(
            body.get("on_hold_timeout"))
    if "auto_delete_in_days" in body:
        fields["auto_delete_in_days"] = body.get("auto_delete_in_days")
    if "telegram_id" in body:
        fields["telegram_id"] = body.get("telegram_id")
    if "contact_number" in body:
        fields["contact_number"] = body.get("contact_number")
    if "flow" in body:
        fields["flow"] = body.get("flow")
    if "group_id" in body:
        fields["group_id"] = body.get("group_id")
    if "tags" in body:
        fields["tags"] = body.get("tags")
    if "next_plans" in body:
        fields["next_plans"] = body.get("next_plans")
    return fields


# --------------------------------------------------------------------- #
# onlines polling (spec §3.7)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/users/onlines")
async def users_onlines(runtime=Depends(get_runtime)):
    """Online usernames + per-user speeds. Zagros keeps no per-user
    live speed series, so speeds report 0 (presence is real evidence
    from the same snapshot rules as /users/online)."""
    _caller()
    online = _online_usernames()
    speeds: dict[str, dict] = {}
    with GetDB() as db:
        rows = db.query(User.username, User.service_id).filter(
            User.username.in_(online or {""})).all()
    for username, service_id in rows:
        speeds[username] = {"upload": 0, "download": 0,
                            "service_id": service_id}
    return {"users": sorted(online), "speeds": speeds}


# --------------------------------------------------------------------- #
# labels (spec §5.2 backend shape; seam §2.7 storage)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/users/label-groups")
def list_label_groups():
    _caller()
    with GetDB() as db:
        groups = db.query(LabelGroup).order_by(LabelGroup.id).all()
        counts = dict(db.query(User.group_id, func.count(User.id)).filter(
            User.group_id.isnot(None)).group_by(User.group_id).all())
        return {"groups": [{
            "id": g.id, "name": g.name,
            "created_at": g.created_at.isoformat() if g.created_at else None,
            "user_count": counts.get(g.id, 0),
        } for g in groups]}


@zagros_admin_router.post("/users/label-groups")
def create_label_group(body: dict):
    _caller()
    name = (body.get("name") or "").strip()
    if not name:
        raise HTTPException(422, "Group name is required")
    with GetDB() as db:
        if db.query(LabelGroup).filter(LabelGroup.name == name).first():
            raise HTTPException(409, "A group with this name already exists")
        group = LabelGroup(name=name)
        db.add(group)
        db.commit()
        db.refresh(group)
        return {"id": group.id, "name": group.name,
                "created_at": group.created_at.isoformat()
                if group.created_at else None, "user_count": 0}


@zagros_admin_router.put("/users/label-groups/{group_id}")
def rename_label_group(group_id: int, body: dict):
    _caller()
    name = (body.get("name") or "").strip()
    if not name:
        raise HTTPException(422, "Group name is required")
    with GetDB() as db:
        group = db.query(LabelGroup).get(group_id)
        if group is None:
            raise HTTPException(404, "Group not found")
        clash = db.query(LabelGroup).filter(
            LabelGroup.name == name, LabelGroup.id != group_id).first()
        if clash:
            raise HTTPException(409, "A group with this name already exists")
        group.name = name
        db.commit()
        return {"id": group.id, "name": group.name}


@zagros_admin_router.delete("/users/label-groups/{group_id}")
def delete_label_group(group_id: int):
    """Deleting a group nulls its members' group_id; tags are untouched
    (§2.7 — the funnel/labels own cleanup, no FK cascade)."""
    _caller()
    with GetDB() as db:
        group = db.query(LabelGroup).get(group_id)
        if group is None:
            raise HTTPException(404, "Group not found")
        db.query(User).filter(User.group_id == group_id).update(
            {User.group_id: None}, synchronize_session=False)
        db.delete(group)
        db.commit()
        return {"detail": "Group deleted"}


@zagros_admin_router.get("/users/tags")
def list_tags():
    _caller()
    with GetDB() as db:
        rows = db.query(UserTag.tag, func.count(UserTag.user_id)).group_by(
            UserTag.tag).order_by(UserTag.tag).all()
        return {"tags": [{"name": tag, "user_count": count}
                         for tag, count in rows]}


# --------------------------------------------------------------------- #
# list + CRUD (spec §3 / §4)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/users")
def list_users(request: Request):
    caller = _caller()
    q: dict[str, Any] = {}
    multi = request.query_params.multi_items()
    for key, value in multi:
        if key in ("username", "admin", "advanced_filters", "group_ids",
                   "tags", "sort"):
            q.setdefault(key.rstrip("[]"), []).append(value)
        elif key.endswith("[]"):
            q.setdefault(key[:-2], []).append(value)
        else:
            q[key] = value
    for flag in ("match_case", "match_whole_word", "tag_match_all"):
        if flag in q:
            q[flag] = str(q[flag]).lower() in ("1", "true", "yes")
    with GetDB() as db:
        return list_users_payload(db, caller, q)


@zagros_admin_router.post("/users")
def create_user(body: dict):
    caller = _caller()
    if "next_plan" in body:
        raise HTTPException(422, NEXT_PLAN_MESSAGE)
    username = _validate_username(body.get("username"))
    status = body.get("status") or "active"
    if status not in ("active", "on_hold"):
        raise HTTPException(422, "invalid user status")
    _validate_on_hold(status, body.get("on_hold_expire_duration"),
                      body.get("expire"))
    service_id = body.get("service_id")
    detected = _detect_service(body.get("inbounds"))
    if detected is not None:
        service_id = detected
    # Service-only gate (operator decision, 2026-12-10): creation requires a service;
    # direct grants are refused even alongside one. Template-carried
    # grants are direct grants too — a template may still shape
    # quota/expiry, never inbound access.
    from app.platform import service_gate
    service_gate.require_service_for_create(
        service_id, core_access=body.get("core_access"),
        proxies=body.get("proxies"))
    key = _normalize_key(body.get("credential_key")) \
        or creds.generate_credential_key()

    fields = _common_fields(body)
    if service_id is not None:
        # Placeholder proxies satisfy the engine's access invariant;
        # set_user_service rebuilds the real grants from the service.
        proxies = {"vless": {}}
    else:
        proxies = _materialized_proxies(key, username, body.get("proxies"))
    payload = {
        "username": username,
        "proxies": proxies,
        "status": status,
        "credential_key": key,
        "data_limit_reset_strategy":
            fields.pop("data_limit_reset_strategy", "no_reset"),
        **fields,
    }
    if body.get("template_id") is not None:
        payload["template_id"] = body["template_id"]
    if body.get("core_access") is not None:
        payload["core_access"] = body["core_access"]
    try:
        user_create = UserCreate(**payload)
    except Exception as exc:  # pydantic validation
        raise HTTPException(422, str(exc))

    with GetDB() as db:
        admin_row = _caller_row(db, caller)
        # Assignment gate: a rep may create only on an assigned service
        # (the UI filtered the picker; the API must enforce it too).
        service_gate.require_service_assigned(
            service_id, is_sudo=bool(caller.is_sudo),
            admin_id=admin_row.id)
        _existing = crud.get_user(db, username)
        if (_existing is not None
                and _existing.status != UserStatus.deleted):
            raise HTTPException(409, "User already exists")
        try:
            dbuser = crud.create_user(db, user_create, admin=admin_row)
        except crud.AdminLimitError as exc:
            raise HTTPException(403, str(exc))
        # Service-only gate: no direct/default grants — set_user_service
        # derives the whole grant set from the service.
        try:
            _bridge(dbuser, None)
            if service_id is not None:
                runtime = _runtime()
                dbuser = crud.set_user_service(
                    db, dbuser, int(service_id), runtime=runtime)
                if dbuser.data_limit:
                    svc.accrue_created_traffic(
                        runtime.session_factory, dbuser.admin_id,
                        int(service_id), int(dbuser.data_limit))
        except crud.AdminLimitError as exc:
            _rollback_create(db, dbuser)
            raise HTTPException(403, str(exc))
        except crud.ServiceAssignmentError as exc:
            _rollback_create(db, dbuser)
            raise HTTPException(400, str(exc))
        except Exception as exc:  # noqa: BLE001 — roll the create back
            from app import logger

            logger.warning("clients create bridge failed: %s", exc)
            _rollback_create(db, dbuser)
            raise HTTPException(400, f"Failed to provision user: {exc}")
        _xray_apply(dbuser, "add")
        return user_payload(dbuser, detail=True,
                            online=_online_usernames())


@zagros_admin_router.get("/users/{username}")
def get_user(username: str):
    caller = _caller()
    with GetDB() as db:
        user = _owned_user(db, caller, username)
        return user_payload(user, detail=True, online=_online_usernames())


@zagros_admin_router.get("/users/{username}/app-delivery")
def user_app_delivery(username: str):
    """FILE/FIELDS delivery sections for the companion app.

    ``links[]`` only ever carries LINK artifacts, so WireGuard/
    AmneziaWG (.conf), OpenConnect (credential fields) and OpenVPN
    (.ovpn + auth fields) never reached the app (APP-PROTOCOL-AUDIT
    finding 7). The sales-panel bridge (users: edit, owns the users it
    created) fetches these sections and folds them into the encrypted
    app envelope. Same ownership contract as the detail read: a
    foreign or missing user is a 404, never a leak. Contents are live
    private keys/passwords — admin-authenticated surface only, exactly
    like ``core-credentials`` (the ``/users`` stem already classifies
    this route under the Users permission section).
    """
    caller = _caller()
    with GetDB() as db:
        _owned_user(db, caller, username)
    runtime = _runtime()
    if runtime is None:
        return {"sections": [],
                "notes": ["platform runtime unavailable"]}
    try:
        from sqlalchemy import select

        from app.persistence.models import UserModel

        with runtime.session_factory() as s:
            row = s.execute(select(UserModel).where(
                UserModel.username == username)).scalars().first()
        uid = None if row is None else row.id
    except Exception:  # noqa: BLE001 — fall back to the repository read
        uid = None
    if uid is None:
        try:
            platform_user = runtime.users.get_user_by_username(username)
            uid = None if platform_user is None else platform_user.id
        except Exception:  # noqa: BLE001
            uid = None
    if uid is None:
        return {"sections": [], "notes": []}
    built = job_loop.run(runtime.portal.build_app_delivery(uid))
    sections, notes = built if built is not None else ([], [])
    return {"sections": sections, "notes": notes}


@zagros_admin_router.put("/users/{username}")
def modify_user(username: str, body: dict):
    caller = _caller()
    if "next_plan" in body:
        raise HTTPException(422, NEXT_PLAN_MESSAGE)
    status = body.get("status")
    if status is not None and status not in ("active", "disabled",
                                             "on_hold"):
        raise HTTPException(422, "invalid user status")
    _validate_on_hold(status, body.get("on_hold_expire_duration"),
                      body.get("expire"))
    service_change = "service_id" in body
    detected = _detect_service(body.get("inbounds"))
    if detected is not None:
        body["service_id"] = detected
        service_change = True

    # Service-only gate: direct grant changes refused; grandfathered
    # users (service_id NULL) keep editing non-grant fields and may be
    # assigned a service, but receive no new direct grants, and a
    # service-managed user cannot be unassigned.
    from app.platform import service_gate
    service_gate.reject_direct_grant_update(
        core_access=body.get("core_access"),
        proxies=body.get("proxies") if isinstance(body.get("proxies"), dict)
        and body["proxies"] else None)
    with GetDB() as db:
        user = _owned_user(db, caller, username)
        service_gate.reject_service_unassign(
            user.service_id, body.get("service_id"),
            service_change=service_change)
        if service_change:
            # Assignment gate on service change/transfer (unchanged
            # service echo is a no-op and stays editable).
            service_gate.require_service_assigned(
                body.get("service_id"), is_sudo=bool(caller.is_sudo),
                admin_id=_caller_row(db, caller).id,
                current_service_id=user.service_id)
        fields = _common_fields(body)
        if status is not None:
            fields["status"] = status
        payload: dict[str, Any] = dict(fields)
        new_key = None
        if "credential_key" in body:
            new_key = _normalize_key(body.get("credential_key"))
            if new_key:
                payload["credential_key"] = new_key
                # Re-materialize the Xray-family proxies from the new
                # key, preserving each protocol's base settings (§2.3).
                current = {(p.type.value if hasattr(p.type, "value")
                            else str(p.type)): (p.settings or {})
                           for p in (user.proxies or [])}
                payload["proxies"] = {
                    proto: (creds.materialize_settings(
                        new_key, username, proto, settings)
                        if proto in creds.XRAY_FAMILY else settings)
                    for proto, settings in current.items()}
        elif isinstance(body.get("proxies"), dict) and body["proxies"]:
            payload["proxies"] = body["proxies"]
        if body.get("core_access") is not None:
            payload["core_access"] = body["core_access"]
        try:
            modify = UserModify(**payload)
        except Exception as exc:
            raise HTTPException(422, str(exc))
        try:
            dbuser = crud.update_user(db, user, modify)
        except crud.AdminLimitError as exc:
            raise HTTPException(403, str(exc))
        grants = body.get("core_access")  # None = PATCH/keep (§0.2)
        _bridge(dbuser, grants)
        if service_change:
            target = body.get("service_id")
            runtime = _runtime()
            dbuser = crud.set_user_service(
                db, dbuser, int(target) if target else None,
                runtime=runtime)
        _xray_apply(dbuser, "update")
        return user_payload(dbuser, detail=True,
                            online=_online_usernames())


@zagros_admin_router.delete("/users/{username}")
def delete_user(username: str):
    caller = _caller()
    with GetDB() as db:
        user = _owned_user(db, caller, username)
        try:
            crud.delete_user_funnel(db, user)
        except crud.DeleteCapError as exc:
            db.rollback()
            raise HTTPException(403, str(exc))
        _xray_apply(user, "remove")
        return {"detail": "User deleted"}


@zagros_admin_router.post("/users/{username}/reset")
def reset_user(username: str):
    caller = _caller()
    with GetDB() as db:
        user = _owned_user(db, caller, username)
        dbuser = crud.reset_user_data_usage(db, user)
        _xray_apply(dbuser, "add")
        return user_payload(dbuser, detail=True,
                            online=_online_usernames())


@zagros_admin_router.post("/users/{username}/revoke_sub")
def revoke_user_sub(username: str):
    caller = _caller()
    with GetDB() as db:
        user = _owned_user(db, caller, username)
        dbuser = crud.revoke_user_sub(db, user)
        _bridge(dbuser, None)
        _xray_apply(dbuser, "update")
        return user_payload(dbuser, detail=True,
                            online=_online_usernames())


@zagros_admin_router.get("/users/{username}/usage")
def user_usage(username: str, days: int = 30):
    """Usage tab source: per-node usage over the trailing window
    (the dialog's period filter maps onto ``days``)."""
    caller = _caller()
    with GetDB() as db:
        user = _owned_user(db, caller, username)
        end = datetime.utcnow()
        start = end - timedelta(days=max(int(days or 30), 1))
        usages = crud.get_user_usages(db, user, start, end)
        return {"usages": [{
            "node_id": u.node_id,
            "node_name": u.node_name,
            "used_traffic": u.used_traffic,
        } for u in usages]}


@zagros_admin_router.get("/users/{username}/ips")
def user_ips(username: str):
    """Online IPs dialog source (spec §3.5): the platform IP-activity
    records for the user, deduped by IP with connection counts."""
    caller = _caller()
    runtime = _runtime()
    with GetDB() as db:
        user = _owned_user(db, caller, username)
        legacy_id = user.id
    if runtime is None:
        return {"records": []}
    from app.platform import monitoring

    platform_user = runtime.users.get_user_by_username(username)
    if platform_user is None:
        return {"records": []}
    result = job_loop.run(monitoring.ip_activity(
        runtime, page=1, page_size=500, user_id=platform_user.id))
    # IPActivityModel rows are per (ip, core, node) lanes: the lane
    # count is the connection evidence; the core id names the lane's
    # protocol family (the model keeps no per-row inbound tags).
    by_ip: dict[str, dict] = {}
    for row in result.get("items", []):
        ip = row.get("ip")
        if not ip:
            continue
        record = by_ip.setdefault(ip, {
            "ip": ip, "operator": None,
            "connections": 0, "protocols": set(), "inbound_tags": set(),
            "node_names": set(), "last_seen": None, "assigned_ips": []})
        record["connections"] += 1
        if row.get("core_id"):
            record["protocols"].add(row["core_id"])
        if row.get("node_name"):
            record["node_names"].add(row["node_name"])
        seen = row.get("last_seen")
        if seen and (record["last_seen"] is None
                     or str(seen) > str(record["last_seen"])):
            record["last_seen"] = seen
    records = []
    for record in by_ip.values():
        record["protocols"] = sorted(record["protocols"])
        record["inbound_tags"] = sorted(record["inbound_tags"])
        record["node_names"] = sorted(record["node_names"])
        records.append(record)
    _ = legacy_id
    return {"records": records}


# --------------------------------------------------------------------- #
# advanced bulk actions (spec §6) — one engine, two routes (§2.11);
# the Services twin lives in services_api (endpoint #9)
# --------------------------------------------------------------------- #

@zagros_admin_router.post("/users/actions")
def bulk_users_action(body: dict):
    caller = _caller()
    from app.platform import bulk_actions

    with GetDB() as db:
        return bulk_actions.run_bulk_action(db, caller, body)
