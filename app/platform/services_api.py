"""Rebecca Services API — ``/api/zagros/services`` (seam map §1.7).

All 14 Rebecca endpoints land here except #9 (per-service bulk
actions), which ships with Block B's bulk engine (checklist B-10 closes
it; the route and its auth rules do not change). Registration order
matters: the literal ``/rhosts`` routes precede ``/{service_id}``.

Auth (§1.7): the router guard maps /services → the ``services`` matrix
section (R-DP6). Reads need matrix ``view`` + handler scoping (sudo sees
all; a non-sudo admin sees only linked services — an unlinked service's
detail is 404, not 403). ALL mutations additionally require
``admin.is_sudo`` in the handler. Analytics (#12–#14) are sudo-only.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict

from app.platform import services as svc
from app.platform.routers import _current_admin, get_runtime, zagros_admin_router

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------- #

def _caller() -> Any:
    admin = _current_admin.get()
    if admin is None:
        raise HTTPException(403, "You're not allowed")
    return admin


def _require_sudo() -> Any:
    admin = _caller()
    if not getattr(admin, "is_sudo", False):
        raise HTTPException(403, "You're not allowed")
    return admin


def _legacy_admin_id(username: str) -> int | None:
    from app.db import GetDB, crud

    with GetDB() as db:
        admin = crud.get_admin(db, username)
        return None if admin is None else admin.id


def _visible_service(runtime, service_id: int, admin) -> dict:
    service = svc.get_service(runtime.session_factory, service_id)
    if service is None:
        raise HTTPException(404, "Service not found")
    if not getattr(admin, "is_sudo", False):
        admin_id = _legacy_admin_id(admin.username)
        linked = svc.admin_service_ids(runtime.session_factory, admin_id) \
            if admin_id is not None else []
        if service_id not in linked:
            raise HTTPException(404, "Service not found")
    return service


def _err(exc: svc.ServiceError) -> HTTPException:
    return HTTPException(exc.status_code, exc.detail)


class HostIn(BaseModel):
    """One membership entry: an existing rhost id, or a bind spec for
    the bind funnel ({core_id, legacy_host_id} / {core_id, core_host_id})."""
    model_config = ConfigDict(extra="allow")

    rhost_id: int | None = None
    core_id: str | None = None
    legacy_host_id: int | None = None
    core_host_id: int | None = None
    sort: int | None = None


def _resolve_hosts(runtime, entries: list[HostIn]) -> list[tuple[int, int]]:
    """Resolve membership entries → [(rhost_id, sort)] with Rebecca's
    create validations (spec §4 #2)."""
    sf = runtime.session_factory
    resolved: list[tuple[int, int]] = []
    seen: set[int] = set()
    for index, entry in enumerate(entries):
        if entry.rhost_id is not None:
            rhost = svc.get_rhost(sf, entry.rhost_id)
            if rhost is None:
                raise HTTPException(
                    400, "One or more hosts could not be found")
            rhost_id = rhost["id"]
        elif entry.core_id is not None and (
                entry.legacy_host_id is not None
                or entry.core_host_id is not None):
            try:
                rhost = svc.bind_rhost(
                    sf, core_id=entry.core_id,
                    legacy_host_id=entry.legacy_host_id,
                    core_host_id=entry.core_host_id)
            except svc.ServiceError as exc:
                if exc.status_code == 404:
                    raise HTTPException(
                        400, "One or more hosts could not be found") from exc
                raise _err(exc) from exc
            rhost_id = rhost["id"]
        else:
            raise HTTPException(400, "One or more hosts could not be found")
        if rhost_id in seen:
            raise HTTPException(
                400, "Duplicate host ids are not allowed in a service")
        seen.add(rhost_id)
        resolved.append(
            (rhost_id, entry.sort if entry.sort is not None else index))
    return resolved


def _validate_admin_ids(admin_ids: list[int]) -> None:
    from app.db import GetDB
    from app.db.models import Admin

    if not admin_ids:
        return
    with GetDB() as db:
        found = {row[0] for row in db.query(Admin.id).filter(
            Admin.id.in_(admin_ids)).all()}
    if set(admin_ids) - found:
        raise HTTPException(400, "One or more admins could not be found")


def _check_flow_rejected(body: BaseModel) -> None:
    extra = getattr(body, "model_extra", None) or {}
    if "flow" in extra or getattr(body, "flow", None) is not None:
        raise HTTPException(
            400, "Flow is configured on VLESS inbounds, not services")


def _placeholder_json(value: Any) -> str:
    if value is None:
        return "{}"
    if isinstance(value, str):
        return value
    return json.dumps(value)


# --------------------------------------------------------------------- #
# rhost discovery for the dialog's Hosts tab (bind-funnel surface)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/services/rhosts")
async def list_rhosts(runtime=Depends(get_runtime)):
    """Existing rhosts (views) + every not-yet-wrapped presentation row
    as a bindable candidate — the Hosts tab's available-hosts source."""
    _caller()
    sf = runtime.session_factory
    from sqlalchemy import select

    from app.persistence.models import CoreHostModel, RHostModel

    with sf() as s:
        rhosts = [svc._rhost_row_dict(r) for r in
                  s.execute(select(RHostModel)).scalars().all()]
        core_rows = s.execute(select(CoreHostModel)).scalars().all()
        wrapped_core = {r["core_host_id"] for r in rhosts
                        if r["core_host_id"] is not None}
        candidates = [{
            "core_id": row.core_id, "core_host_id": row.id,
            "inbound_tag": row.inbound_tag, "remark": row.remark,
            "address": row.address, "port": row.port,
            "is_disabled": bool((row.extras or {}).get("is_disabled", False)),
        } for row in core_rows if row.id not in wrapped_core]

    from app.db import GetDB
    from app.db.models import ProxyHost

    wrapped_legacy = {r["legacy_host_id"] for r in rhosts
                      if r["legacy_host_id"] is not None}
    with GetDB() as db:
        legacy_rows = db.query(ProxyHost).all()
        for host in legacy_rows:
            if host.id in wrapped_legacy:
                continue
            candidates.append({
                "core_id": svc.LEGACY_CORE_ID, "legacy_host_id": host.id,
                "inbound_tag": host.inbound_tag, "remark": host.remark,
                "address": host.address, "port": host.port,
                "is_disabled": bool(host.is_disabled),
            })
    return {
        "rhosts": [svc.rhost_view(sf, r) for r in rhosts],
        "candidates": candidates,
    }


@zagros_admin_router.post("/services/rhosts/bind")
async def bind_rhost(body: HostIn, runtime=Depends(get_runtime)):
    _require_sudo()
    if body.core_id is None:
        raise HTTPException(400, "core_id is required")
    try:
        rhost = await asyncio.to_thread(
            svc.bind_rhost, runtime.session_factory, core_id=body.core_id,
            legacy_host_id=body.legacy_host_id,
            core_host_id=body.core_host_id)
    except svc.ServiceError as exc:
        raise _err(exc) from exc
    return svc.rhost_view(runtime.session_factory, rhost)


# --------------------------------------------------------------------- #
# Block C (C-3) — the Rebecca Hosts layer over the same rhost store.
# One page, two layers: these endpoints manage rhost IDENTITY and
# service membership only; presentation editing stays on the per-core
# host APIs (/cores/{core_id}/hosts) — no second writer is created.
# Routes sit under /hosts → the matrix "hosts" section (R-DP6).
# --------------------------------------------------------------------- #

class RHostDisabledIn(BaseModel):
    disabled: bool


@zagros_admin_router.get("/hosts/rhosts")
async def list_rhosts_layer(runtime=Depends(get_runtime)):
    """Every rhost (read-through view) + its service memberships, plus
    the bindable presentation rows that are not wrapped yet."""
    _caller()
    sf = runtime.session_factory
    data = await list_rhosts(runtime=runtime)
    views = []
    for view in data["rhosts"]:
        entry = dict(view)
        entry["memberships"] = await asyncio.to_thread(
            svc.rhost_memberships, sf, view["id"])
        views.append(entry)
    return {"rhosts": views, "candidates": data["candidates"]}


@zagros_admin_router.post("/hosts/rhosts/bind")
async def bind_rhost_layer(body: HostIn, runtime=Depends(get_runtime)):
    return await bind_rhost(body=body, runtime=runtime)


@zagros_admin_router.post("/hosts/rhosts/{rhost_id}/disabled")
async def set_rhost_disabled_layer(rhost_id: int, body: RHostDisabledIn,
                                   runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    rhost = await asyncio.to_thread(svc.get_rhost, sf, rhost_id)
    if rhost is None:
        raise HTTPException(404, "Host not found")
    await asyncio.to_thread(svc.set_rhost_disabled, sf, rhost_id,
                            body.disabled)
    # §1.6: disabling/enabling an rhost is a CONTENT edit — every
    # containing service's members refresh through the §1.2 funnel.
    memberships = await asyncio.to_thread(svc.rhost_memberships, sf,
                                          rhost_id)
    for membership in memberships:
        await asyncio.to_thread(_refresh_members,
                                membership["service_id"])
    rhost = await asyncio.to_thread(svc.get_rhost, sf, rhost_id)
    view = svc.rhost_view(sf, rhost)
    view["memberships"] = memberships
    return view


@zagros_admin_router.delete("/hosts/rhosts/{rhost_id}")
async def delete_rhost_layer(rhost_id: int,
                             runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    rhost = await asyncio.to_thread(svc.get_rhost, sf, rhost_id)
    if rhost is None:
        raise HTTPException(404, "Host not found")
    memberships = await asyncio.to_thread(svc.rhost_memberships, sf,
                                          rhost_id)
    if memberships:
        names = ", ".join(m["service_name"] for m in memberships)
        raise HTTPException(
            409, f"Host is a member of service(s): {names}. "
                 "Remove it from the service first.")
    await asyncio.to_thread(svc.delete_rhost, sf, rhost_id)
    return {"deleted": rhost_id}


@zagros_admin_router.get("/services/admins")
async def list_service_admins(runtime=Depends(get_runtime)):
    """Admin directory for the dashboard's Admins-tab picker: the legacy
    admin payload is username-keyed and carries no numeric id, so the
    picker needs this id↔username map (registered BEFORE the
    ``{service_id}`` routes so the literal segment wins)."""
    _caller()
    from app.db import GetDB
    from app.db.models import Admin as LegacyAdmin

    def _rows():
        with GetDB() as db:
            return [{"id": row.id, "username": row.username,
                     "is_sudo": bool(row.is_sudo)}
                    for row in db.query(LegacyAdmin).order_by(
                        LegacyAdmin.username).all()]

    return {"admins": await asyncio.to_thread(_rows)}


# --------------------------------------------------------------------- #
# #1 list · #2 create
# --------------------------------------------------------------------- #

class ServiceCreate(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str | None = None
    description: str | None = None
    admin_ids: list[int] = []
    hosts: list[HostIn] = []
    usage_coefficient: float | None = None
    subscription_placeholder_settings: Any = None
    flow: str | None = None


@zagros_admin_router.get("/services")
async def list_services(name: str | None = None, offset: int | None = None,
                        limit: str | None = None,
                        runtime=Depends(get_runtime)):
    admin = _caller()
    sf = runtime.session_factory
    limit_value: int | None = 20
    if limit is not None:
        if limit.lower() in ("null", "none"):
            limit_value = None
        else:
            try:
                limit_value = int(limit)
            except ValueError:
                raise HTTPException(400, "limit must be an integer") from None
    only_ids = None
    if not getattr(admin, "is_sudo", False):
        admin_id = _legacy_admin_id(admin.username)
        only_ids = svc.admin_service_ids(sf, admin_id) \
            if admin_id is not None else []
    def _load():
        services, total = svc.list_services(
            sf, name=name, offset=offset, limit=limit_value,
            only_ids=only_ids)
        return svc.service_base_payloads(sf, services), total

    payloads, total = await asyncio.to_thread(_load)
    return {"services": payloads, "total": total}


@zagros_admin_router.post("/services", status_code=201)
async def create_service(body: ServiceCreate, runtime=Depends(get_runtime)):
    _require_sudo()
    _check_flow_rejected(body)
    if not body.name or not body.name.strip():
        raise HTTPException(400, "Name is required")
    if not body.hosts:
        raise HTTPException(400, "At least one host is required")
    sf = runtime.session_factory
    if await asyncio.to_thread(svc.find_service_by_name, sf, body.name):
        raise HTTPException(409, "Service already exists")
    try:
        coefficient = svc.validate_coefficient(
            body.usage_coefficient if body.usage_coefficient is not None
            else 1.0, allow_none=False)
    except svc.ServiceError as exc:
        raise _err(exc) from exc
    _validate_admin_ids(body.admin_ids)
    members = _resolve_hosts(runtime, body.hosts)
    service = await asyncio.to_thread(
        svc.create_service, sf, name=body.name,
        description=body.description, usage_coefficient=coefficient,
        subscription_placeholder_settings=_placeholder_json(
            body.subscription_placeholder_settings))
    await asyncio.to_thread(
        svc.replace_service_hosts, sf, service["id"], members)
    for admin_id in body.admin_ids:
        await asyncio.to_thread(svc.upsert_link, sf, admin_id, service["id"])
    return svc.service_detail_payload(sf, service)


# --------------------------------------------------------------------- #
# #3 detail · #4 update · #5 delete
# --------------------------------------------------------------------- #

class ServiceUpdate(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str | None = None
    description: str | None = None
    usage_coefficient: float | None = None
    subscription_placeholder_settings: Any = None
    hosts: list[HostIn] | None = None
    admin_ids: list[int] | None = None
    flow: str | None = None


@zagros_admin_router.get("/services/{service_id}")
async def get_service_detail(service_id: int, runtime=Depends(get_runtime)):
    admin = _caller()
    service = _visible_service(runtime, service_id, admin)
    return svc.service_detail_payload(runtime.session_factory, service)


@zagros_admin_router.put("/services/{service_id}")
async def update_service(service_id: int, body: ServiceUpdate,
                         runtime=Depends(get_runtime)):
    _require_sudo()
    _check_flow_rejected(body)
    sf = runtime.session_factory
    service = svc.get_service(sf, service_id)
    if service is None:
        raise HTTPException(404, "Service not found")
    fields_set = body.model_fields_set
    fields: dict[str, Any] = {}
    if "name" in fields_set:
        if not body.name or not body.name.strip():
            raise HTTPException(400, "Name is required")
        existing = await asyncio.to_thread(
            svc.find_service_by_name, sf, body.name)
        if existing is not None and existing["id"] != service_id:
            raise HTTPException(409, "Service already exists")
        fields["name"] = body.name
    if "description" in fields_set:
        fields["description"] = body.description
    if "usage_coefficient" in fields_set:
        try:
            fields["usage_coefficient"] = svc.validate_coefficient(
                body.usage_coefficient, allow_none=False)
        except svc.ServiceError as exc:
            raise _err(exc) from exc
    if "subscription_placeholder_settings" in fields_set:
        fields["subscription_placeholder_settings"] = _placeholder_json(
            body.subscription_placeholder_settings)
    if fields:
        service = await asyncio.to_thread(
            svc.update_service_row, sf, service_id, fields)
    if "admin_ids" in fields_set and body.admin_ids is not None:
        _validate_admin_ids(body.admin_ids)
        await asyncio.to_thread(
            svc.replace_service_admins, sf, service_id, body.admin_ids)
    if "hosts" in fields_set and body.hosts is not None:
        before = await asyncio.to_thread(
            svc.enabled_inbound_tags, sf, service_id)
        members = _resolve_hosts(runtime, body.hosts)
        await asyncio.to_thread(
            svc.replace_service_hosts, sf, service_id, members)
        after = await asyncio.to_thread(
            svc.enabled_inbound_tags, sf, service_id)
        if before != after:
            # §1.6: the enabled inbound-tag set changed → refresh every
            # member through the §1.2 funnel. A pure reorder skips this.
            await asyncio.to_thread(_refresh_members, service_id)
    return svc.service_detail_payload(sf, service)


def _refresh_members(service_id: int) -> None:
    from app.db import GetDB, crud
    from app.db.models import User

    with GetDB() as db:
        users = db.query(User).filter(User.service_id == service_id).all()
        for user in users:
            if getattr(user.status, "value", user.status) == "deleted":
                continue
            crud.set_user_service(db, user, service_id)


def _service_members(service_id: int) -> list[dict]:
    from app.db import GetDB
    from app.db.models import User

    with GetDB() as db:
        users = db.query(User).filter(User.service_id == service_id).all()
        return [{
            "id": u.id, "username": u.username, "admin_id": u.admin_id,
            "status": getattr(u.status, "value", u.status),
            "lifetime_used_traffic": int(u.lifetime_used_traffic or 0),
        } for u in users]


class ServiceDelete(BaseModel):
    mode: str | None = None
    target_service_id: int | None = None
    unlink_admins: bool | None = None


@zagros_admin_router.delete("/services/{service_id}")
async def delete_service(service_id: int, body: ServiceDelete | None = None,
                         runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    service = svc.get_service(sf, service_id)
    if service is None:
        raise HTTPException(404, "Service not found")
    body = body or ServiceDelete()
    mode = body.mode or "transfer_users"
    if mode not in ("transfer_users", "delete_users"):
        raise HTTPException(400, "mode must be 'transfer_users' or 'delete_users'")
    links = await asyncio.to_thread(svc.list_links, sf, service_id)
    if links and not body.unlink_admins:
        raise HTTPException(
            400, "Service has admins assigned. Unlink them before deleting.")
    members = [m for m in await asyncio.to_thread(
        _service_members, service_id) if m["status"] != "deleted"]
    if mode == "transfer_users":
        if members:
            target_id = body.target_service_id
            if target_id is None:
                raise HTTPException(400, "target_service_id is required")
            if target_id == service_id:
                raise HTTPException(
                    400, "target_service_id must differ from the deleted service")
            if svc.get_service(sf, target_id) is None:
                raise HTTPException(400, "Target service not found")
            await asyncio.to_thread(_transfer_members, service_id, target_id)
    else:
        await asyncio.to_thread(
            _delete_members, runtime, service_id, members)
    await asyncio.to_thread(svc.delete_service_rows, sf, service_id)
    return Response(status_code=204)


def _transfer_members(service_id: int, target_id: int) -> None:
    from app.db import GetDB, crud
    from app.db.models import User

    with GetDB() as db:
        users = db.query(User).filter(User.service_id == service_id).all()
        for user in users:
            if getattr(user.status, "value", user.status) == "deleted":
                continue
            crud.set_user_service(db, user, target_id)


def _delete_members(runtime, service_id: int, members: list[dict]) -> None:
    """Endpoint #5 delete_users mode — routed through Block B's §2.5
    delete funnel: the credit lands exactly once (the funnel's status
    guard), the legacy row stays with status ``deleted`` AND its
    ``service_id`` (accounting history; service counts exclude deleted),
    and revocation — not platform-row removal — is the engine event."""
    from app.db import GetDB, crud
    from app.db.models import User

    for member in members:
        with GetDB() as db:
            user = db.query(User).get(member["id"])
            if user is not None:
                crud.delete_user_funnel(db, user, runtime=runtime)


# --------------------------------------------------------------------- #
# #6 reset-usage · #7 link limits
# --------------------------------------------------------------------- #

@zagros_admin_router.post("/services/{service_id}/reset-usage")
async def reset_service_usage(service_id: int, runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    service = svc.get_service(sf, service_id)
    if service is None:
        raise HTTPException(404, "Service not found")
    try:
        await asyncio.to_thread(svc.reset_service_usage, sf, service_id)
    except svc.ServiceError as exc:
        raise _err(exc) from exc
    # §1.4 trigger (c): reconcile for every linked admin.
    for link in await asyncio.to_thread(svc.list_links, sf, service_id):
        await svc.reconcile_service_link(runtime, link["admin_id"], service_id)
    return svc.service_detail_payload(sf, svc.get_service(sf, service_id))


@zagros_admin_router.put("/services/{service_id}/admins/{admin_id}/limits")
async def update_link_limits(service_id: int, admin_id: int, request: Request,
                             runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    if svc.get_service(sf, service_id) is None:
        raise HTTPException(404, "Service not found")
    link = await asyncio.to_thread(svc.get_link, sf, admin_id, service_id)
    if link is None:
        raise HTTPException(404, "Admin service link not found")
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        body = {}
    if not isinstance(body, dict):
        raise HTTPException(400, "JSON object body required")
    from app.db import GetDB
    from app.db.models import Admin

    with GetDB() as db:
        target_admin = db.query(Admin).get(admin_id)
    try:
        validated = svc.validate_link_fields(body, target_admin=target_admin)
    except svc.ServiceError as exc:
        raise _err(exc) from exc
    link = await asyncio.to_thread(
        svc.upsert_link, sf, admin_id, service_id, validated)
    # §1.4 trigger (b).
    await svc.reconcile_service_link(runtime, admin_id, service_id)
    return svc.link_payload(sf, link)


@zagros_admin_router.post(
    "/services/{service_id}/admins/{admin_id}/reset-deleted-usage")
async def reset_link_deleted_usage(service_id: int, admin_id: int,
                                   runtime=Depends(get_runtime)):
    """Detail-section row action (spec §3.2): zero the link's
    deleted_users_usage counter — its sole dashboard writer (the counter
    itself is written only by the delete funnel, §1.5)."""
    _require_sudo()
    sf = runtime.session_factory
    if svc.get_service(sf, service_id) is None:
        raise HTTPException(404, "Service not found")
    link = await asyncio.to_thread(svc.get_link, sf, admin_id, service_id)
    if link is None:
        raise HTTPException(404, "Admin service link not found")
    link = await asyncio.to_thread(
        svc.upsert_link, sf, admin_id, service_id,
        {"deleted_users_usage": 0})
    return svc.link_payload(sf, link)


# --------------------------------------------------------------------- #
# #8 per-service users list (Block B re-points this at its list engine;
# route + auth unchanged — §1.7)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/services/{service_id}/users")
async def list_service_users(service_id: int, offset: int | None = None,
                             limit: int | None = None, search: str | None = None,
                             status: str | None = None,
                             runtime=Depends(get_runtime)):
    admin = _caller()
    sf = runtime.session_factory
    _visible_service(runtime, service_id, admin)
    caller_id = None
    if not getattr(admin, "is_sudo", False):
        caller_id = _legacy_admin_id(admin.username)
        link = await asyncio.to_thread(
            svc.get_link, sf, caller_id, service_id) if caller_id else None
        if link is not None and not link["show_user_traffic"]:
            raise HTTPException(403, "Viewing user traffic is disabled.")
    # Block B re-point (§1.7): rows come from the Clients list engine —
    # same Rebecca payload shape as /api/zagros/users; route + auth +
    # the show_user_traffic 403 above are unchanged.
    from app.db import GetDB
    from app.platform import users_api

    def _rows():
        with GetDB() as db:
            q = {"search": search or "", "status": status,
                 "offset": offset or 0,
                 "limit": 50 if limit is None else limit}
            payload = users_api.list_users_payload(
                db, admin, q, forced_service_id=service_id)
            return payload["users"], payload["total"]

    users, total = await asyncio.to_thread(_rows)
    return {"users": users, "total": total}


@zagros_admin_router.post("/services/{service_id}/users/actions")
def service_users_action(service_id: int, body: dict,
                         runtime=Depends(get_runtime)):
    """Endpoint #9 (deferred from Block A to the Block B bulk engine,
    §1.7): the SAME engine as POST /api/zagros/users/actions with the
    service forced as the targeting scope (§2.11)."""
    from app.db import GetDB
    from app.platform import bulk_actions

    admin = _caller()
    _visible_service(runtime, service_id, admin)
    with GetDB() as db:
        return bulk_actions.run_bulk_action(
            db, admin, body, forced_service_id=service_id)


# --------------------------------------------------------------------- #
# #10/#11 auto-inbound (S-6: legacy core only, tag setservice-{id})
# --------------------------------------------------------------------- #

def _auto_tag(service_id: int) -> str:
    return f"setservice-{service_id}"


def _legacy_inbound_exists(tag: str) -> bool:
    from app.db import GetDB
    from app.db.models import ProxyInbound

    with GetDB() as db:
        return db.query(ProxyInbound).filter(
            ProxyInbound.tag == tag).first() is not None


async def _xray_catalog_tags(runtime) -> set[str]:
    from app.platform.inbounds import catalog as build_catalog

    groups = await build_catalog(runtime)
    for group in groups:
        if group.core_id == svc.LEGACY_CORE_ID:
            return {i.tag for i in group.inbounds}
    return set()


@zagros_admin_router.post("/services/{service_id}/auto-inbound")
async def create_auto_inbound(service_id: int, runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    if svc.get_service(sf, service_id) is None:
        raise HTTPException(404, "Service not found")
    tag = _auto_tag(service_id)
    if _legacy_inbound_exists(tag) or tag in await _xray_catalog_tags(runtime):
        raise HTTPException(400, "Auto inbound already exists")
    from app.platform.routers import _driver_or_404, _materialize_hook
    from app.studio.ports import host_listening_ports, studio_used_ports, suggest_port
    from app.studio.service import InboundSpec, StudioError

    driver = _driver_or_404(runtime, svc.LEGACY_CORE_ID)
    # Port allocation scans listener_claims() across ALL cores to PICK
    # a free port. Correctness no longer depends on this scan: Block C's
    # C-5 enforces collisions inside CoreManager.apply_studio_document
    # (the funnel this handler's materialize hook ends in), which
    # rejects a colliding apply naming both owners.
    excluded = await studio_used_ports(runtime)
    excluded |= host_listening_ports()
    for core_id in runtime.core_manager.list_cores():
        try:
            claims = await runtime.core_manager.get(core_id).listener_claims()
            excluded |= {int(c.port) for c in claims if getattr(c, "port", None)}
        except Exception:  # noqa: BLE001 — a core without claims API
            continue
    try:
        port = suggest_port(excluded)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, "No available port found") from exc
    if port in excluded:
        raise HTTPException(500, "No available port found")
    spec = InboundSpec(
        tag=tag, protocol="vless", listen="0.0.0.0", port=port,
        settings={"transport": "tcp", "security": "none"})
    try:
        result = await runtime.studio.wizard_create(
            driver, spec, _materialize_hook(runtime, svc.LEGACY_CORE_ID, driver))
    except StudioError as exc:
        raise HTTPException(422, str(exc)) from exc
    if not result.valid:
        raise HTTPException(422, {"errors": result.errors})
    await asyncio.to_thread(_ensure_legacy_inbound_row, tag)
    return {"tag": tag, "port": port, "created": True}


def _ensure_legacy_inbound_row(tag: str) -> None:
    from app.db import GetDB, crud

    with GetDB() as db:
        crud.get_or_create_inbound(db, tag)
        db.commit()


@zagros_admin_router.delete("/services/{service_id}/auto-inbound")
async def delete_auto_inbound(service_id: int, runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    if svc.get_service(sf, service_id) is None:
        raise HTTPException(404, "Service not found")
    tag = _auto_tag(service_id)
    if not _legacy_inbound_exists(tag) and \
            tag not in await _xray_catalog_tags(runtime):
        raise HTTPException(404, "Auto inbound not found")
    # Seam §1.7: refuse while any rhost wraps the auto inbound.
    members = await asyncio.to_thread(svc.service_rhosts, sf, service_id)
    with sf() as s:
        from sqlalchemy import select as _select

        from app.persistence.models import RHostModel
        wrapped = s.execute(_select(RHostModel).where(
            RHostModel.core_id == svc.LEGACY_CORE_ID,
            RHostModel.inbound_tag == tag)).scalars().first()
    if wrapped is not None:
        raise HTTPException(
            400, "Inbound has hosts assigned. Remove hosts before deleting.")
    from app.platform.routers import _driver_or_404, _materialize_hook
    from app.studio.service import StudioError

    driver = _driver_or_404(runtime, svc.LEGACY_CORE_ID)
    try:
        result = await runtime.studio.wizard_delete(
            driver, tag, _materialize_hook(runtime, svc.LEGACY_CORE_ID, driver))
    except StudioError as exc:
        raise HTTPException(422, str(exc)) from exc
    if not result.valid:
        raise HTTPException(422, {"errors": result.errors})
    await asyncio.to_thread(_remove_legacy_inbound_row, tag)
    return {"tag": tag, "deleted": True}


def _remove_legacy_inbound_row(tag: str) -> None:
    from app.db import GetDB, crud

    with GetDB() as db:
        crud.remove_inbound_row(db, tag)


# --------------------------------------------------------------------- #
# #12–#14 analytics (sudo only) — over platform usage_records of the
# service's non-deleted users (§1.7)
# --------------------------------------------------------------------- #

def _parse_range(start: str | None, end: str | None) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    end_dt = _parse_ts(end) or now
    start_dt = _parse_ts(start) or (end_dt - timedelta(days=30))
    return start_dt, end_dt


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        ts = float(value)
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except (TypeError, ValueError):
        pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _bucket_points(rows: list, start: datetime, end: datetime,
                   granularity: str) -> list[dict]:
    step = timedelta(hours=1) if granularity == "hour" else timedelta(days=1)
    buckets: dict[datetime, int] = {}
    cursor = start.replace(
        minute=0, second=0, microsecond=0) if granularity == "hour" \
        else start.replace(hour=0, minute=0, second=0, microsecond=0)
    while cursor <= end:
        buckets[cursor] = 0
        cursor += step
    for recorded_at, total in rows:
        stamp = recorded_at
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        key = stamp.replace(minute=0, second=0, microsecond=0) \
            if granularity == "hour" else stamp.replace(
                hour=0, minute=0, second=0, microsecond=0)
        if key in buckets:
            buckets[key] += int(total or 0)
    return [{"timestamp": int(ts.timestamp()), "used_traffic": value}
            for ts, value in sorted(buckets.items())]


def _service_platform_user_ids(sf, service_id: int) -> list[int]:
    from sqlalchemy import select

    from app.persistence.models import UserModel

    with sf() as s:
        rows = s.execute(select(UserModel.id, UserModel.status).where(
            UserModel.service_id == service_id)).all()
    return [uid for uid, status in rows if status != "deleted"]


def _usage_rows(sf, user_ids: list[int], start: datetime, end: datetime):
    from sqlalchemy import func, select

    from app.persistence.models import UsageRecordModel

    if not user_ids:
        return []
    with sf() as s:
        rows = s.execute(
            select(UsageRecordModel.recorded_at,
                   func.sum(UsageRecordModel.uplink_bytes
                            + UsageRecordModel.downlink_bytes))
            .where(UsageRecordModel.user_id.in_(user_ids),
                   UsageRecordModel.recorded_at >= start,
                   UsageRecordModel.recorded_at <= end)
            .group_by(UsageRecordModel.recorded_at)).all()
    return [(r[0], r[1]) for r in rows]


@zagros_admin_router.get("/services/{service_id}/usage/timeseries")
async def service_usage_timeseries(service_id: int, start: str | None = None,
                                   end: str | None = None,
                                   granularity: str = "day",
                                   runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    if svc.get_service(sf, service_id) is None:
        raise HTTPException(404, "Service not found")
    start_dt, end_dt = _parse_range(start, end)
    gran = "hour" if granularity == "hour" else "day"
    user_ids = await asyncio.to_thread(
        _service_platform_user_ids, sf, service_id)
    rows = await asyncio.to_thread(_usage_rows, sf, user_ids, start_dt, end_dt)
    return {"service_id": service_id, "granularity": gran,
            "points": _bucket_points(rows, start_dt, end_dt, gran)}


def _legacy_admin_of_platform_users(sf, user_ids: list[int]) -> dict[int, int | None]:
    """platform user id → LEGACY admin id (links are keyed by legacy id)."""
    from sqlalchemy import select

    from app.persistence.models import UserModel

    with sf() as s:
        names = dict(s.execute(select(UserModel.id, UserModel.username).where(
            UserModel.id.in_(user_ids))).all()) if user_ids else {}
    from app.db import GetDB
    from app.db.models import User as LegacyUser

    out: dict[int, int | None] = {}
    with GetDB() as db:
        for platform_id, username in names.items():
            legacy = db.query(LegacyUser).filter(
                LegacyUser.username == username).one_or_none()
            out[platform_id] = None if legacy is None else legacy.admin_id
    return out


@zagros_admin_router.get("/services/{service_id}/usage/admins")
async def service_usage_admins(service_id: int, start: str | None = None,
                               end: str | None = None,
                               runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    if svc.get_service(sf, service_id) is None:
        raise HTTPException(404, "Service not found")
    start_dt, end_dt = _parse_range(start, end)
    user_ids = await asyncio.to_thread(
        _service_platform_user_ids, sf, service_id)
    admin_of = await asyncio.to_thread(
        _legacy_admin_of_platform_users, sf, user_ids)
    from sqlalchemy import func, select

    from app.persistence.models import UsageRecordModel

    totals: dict[int | None, int] = {}
    if user_ids:
        with sf() as s:
            rows = s.execute(
                select(UsageRecordModel.user_id,
                       func.sum(UsageRecordModel.uplink_bytes
                                + UsageRecordModel.downlink_bytes))
                .where(UsageRecordModel.user_id.in_(user_ids),
                       UsageRecordModel.recorded_at >= start_dt,
                       UsageRecordModel.recorded_at <= end_dt)
                .group_by(UsageRecordModel.user_id)).all()
        for user_id, total in rows:
            key = admin_of.get(user_id)
            totals[key] = totals.get(key, 0) + int(total or 0)
    links = await asyncio.to_thread(svc.list_links, sf, service_id)
    for link in links:
        totals.setdefault(link["admin_id"], 0)
    usernames = svc.legacy_admin_usernames(
        [a for a in totals if a is not None])
    out = []
    for admin_id in sorted(totals, key=lambda a: (a is None, a or 0)):
        out.append({
            "admin_id": admin_id,
            "username": "Unassigned" if admin_id is None
                        else usernames.get(admin_id),
            "used_traffic": totals[admin_id],
        })
    if not any(row["admin_id"] is None for row in out):
        out.append({"admin_id": None, "username": "Unassigned",
                    "used_traffic": 0})
    return {"service_id": service_id, "admins": out}


@zagros_admin_router.get("/services/{service_id}/usage/admin-timeseries")
async def service_usage_admin_timeseries(
        service_id: int, admin_id: str = Query(...),
        start: str | None = None, end: str | None = None,
        granularity: str = "day", runtime=Depends(get_runtime)):
    _require_sudo()
    sf = runtime.session_factory
    if svc.get_service(sf, service_id) is None:
        raise HTTPException(404, "Service not found")
    start_dt, end_dt = _parse_range(start, end)
    gran = "hour" if granularity == "hour" else "day"
    target: int | None = None
    if admin_id.strip().lower() not in ("", "null", "none", "unassigned", "0"):
        try:
            target = int(admin_id)
        except ValueError:
            raise HTTPException(400, "admin_id must be an integer") from None
    user_ids = await asyncio.to_thread(
        _service_platform_user_ids, sf, service_id)
    admin_of = await asyncio.to_thread(
        _legacy_admin_of_platform_users, sf, user_ids)
    scoped = [uid for uid in user_ids if admin_of.get(uid) == target]
    rows = await asyncio.to_thread(_usage_rows, sf, scoped, start_dt, end_dt)
    username = "Unassigned" if target is None else \
        svc.legacy_admin_username(target)
    return {
        "service_id": service_id, "admin_id": target, "username": username,
        "start": int(start_dt.timestamp()), "end": int(end_dt.timestamp()),
        "granularity": gran,
        "points": _bucket_points(rows, start_dt, end_dt, gran),
    }
