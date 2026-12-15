"""Rebecca Services — platform-side domain module (seam map §1).

All Block A platform logic lives here or in ``provisioning.py``:

* ``rhosts`` — the Rebecca host wrapper (§4): bind funnel + read-through.
* ``services`` / ``service_admins`` / ``service_hosts`` stores + payloads.
* Counter writers (§1.5, O-5 — one writer per counter, all named here).
* The service reconcile (§1.4) — the ONLY writer of
  ``users.service_limit_disabled_at`` in either store (§0.3).
* The admin auth gate (§1.7).

Cross-store discipline: legacy reads/writes go through ``app.db`` (O-1);
the only legacy→platform crossing for user data is the provisioning
bridge (O-3). Legacy imports are lazy — ``app.db`` pulls in the legacy
router stack and must not load at platform import time.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from app.persistence.models import (
    CoreHostModel,
    RHostModel,
    ServiceAdminModel,
    ServiceHostModel,
    ServiceModel,
    UserModel,
)

logger = logging.getLogger(__name__)

LEGACY_CORE_ID = "xray"

COEFF_MIN, COEFF_MAX = 0.01, 100.0


class ServiceError(Exception):
    """Domain error carrying the HTTP shape the API layer must surface."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def validate_coefficient(value: Any, *, allow_none: bool) -> float | None:
    """Rebecca range 0.01–100, stored rounded to 2 dp (Services spec §2.1)."""
    if value is None:
        if allow_none:
            return None
        raise ServiceError(400, "usage_coefficient is required")
    try:
        coeff = float(value)
    except (TypeError, ValueError):
        raise ServiceError(400, "usage_coefficient must be a number") from None
    if not (COEFF_MIN <= coeff <= COEFF_MAX):
        raise ServiceError(
            400, "usage_coefficient must be between 0.01 and 100")
    return round(coeff, 2)


# --------------------------------------------------------------------- #
# rhosts (§4) — bind funnel + read-through
# --------------------------------------------------------------------- #

def _clear_tag_order_cache() -> None:
    try:
        from app.subscription.share import clear_service_tag_order_cache

        clear_service_tag_order_cache()
    except Exception:  # noqa: BLE001 — cache hygiene must never break writes
        pass


def bind_rhost(session_factory, *, core_id: str,
               legacy_host_id: int | None = None,
               core_host_id: int | None = None) -> dict:
    """The ONLY creator of rhosts (§4.1). Loads the presentation row,
    verifies it belongs to ``core_id``, copies ``inbound_tag`` from the
    row, and inserts. Wrapping the same presentation row twice returns
    the existing rhost (one rhost per presentation row — they are shared
    by services, never aliased)."""
    if (legacy_host_id is None) == (core_host_id is None):
        raise ServiceError(
            400, "exactly one of legacy_host_id / core_host_id is required")
    if legacy_host_id is not None:
        if core_id != LEGACY_CORE_ID:
            raise ServiceError(400, "legacy hosts belong to the xray core")
        from app.db import GetDB
        from app.db.models import ProxyHost

        with GetDB() as db:
            host = db.query(ProxyHost).get(legacy_host_id)
            if host is None:
                raise ServiceError(404, "legacy host not found")
            tag = host.inbound_tag
        kind = "legacy_host"
    else:
        with session_factory() as s:
            row = s.get(CoreHostModel, core_host_id)
            if row is None:
                raise ServiceError(404, "core host not found")
            if row.core_id != core_id:
                raise ServiceError(
                    400, "core host belongs to a different core")
            tag = row.inbound_tag
        kind = "core_host"

    with session_factory() as s:
        existing = None
        if legacy_host_id is not None:
            existing = s.execute(select(RHostModel).where(
                RHostModel.legacy_host_id == legacy_host_id)).scalar_one_or_none()
        else:
            existing = s.execute(select(RHostModel).where(
                RHostModel.core_host_id == core_host_id)).scalar_one_or_none()
        if existing is not None:
            if existing.core_id == core_id and existing.inbound_tag == tag:
                return _rhost_row_dict(existing)
            # Stale wrap: the presentation id was recycled by a NEW row
            # (core_hosts replace_tags churns row ids) — the old rhost
            # names a different (core, tag) than the row now living at
            # this id. Drop the stale wrap and bind fresh; memberships
            # referencing it were for the vanished row.
            s.delete(existing)
            s.flush()
        row = RHostModel(
            core_id=core_id, inbound_tag=tag, presentation_kind=kind,
            legacy_host_id=legacy_host_id, core_host_id=core_host_id,
            is_disabled=False)
        s.add(row)
        s.commit()
        s.refresh(row)
        return _rhost_row_dict(row)


def _rhost_row_dict(row: RHostModel) -> dict:
    return {
        "id": row.id, "core_id": row.core_id, "inbound_tag": row.inbound_tag,
        "presentation_kind": row.presentation_kind,
        "legacy_host_id": row.legacy_host_id, "core_host_id": row.core_host_id,
        "is_disabled": bool(row.is_disabled),
    }


def get_rhost(session_factory, rhost_id: int) -> dict | None:
    with session_factory() as s:
        row = s.get(RHostModel, rhost_id)
        return None if row is None else _rhost_row_dict(row)


def set_rhost_disabled(session_factory, rhost_id: int, disabled: bool) -> None:
    _clear_tag_order_cache()
    with session_factory() as s:
        row = s.get(RHostModel, rhost_id)
        if row is not None:
            row.is_disabled = bool(disabled)
            s.commit()


def rhost_memberships(session_factory, rhost_id: int) -> list[dict]:
    """Services currently containing this rhost (Block C, C-3): the
    Hosts surface shows membership and the delete guard names them."""
    with session_factory() as s:
        rows = s.execute(
            select(ServiceHostModel, ServiceModel)
            .join(ServiceModel, ServiceModel.id == ServiceHostModel.service_id)
            .where(ServiceHostModel.rhost_id == rhost_id)
            .order_by(ServiceModel.id)
        ).all()
        return [{"service_id": int(sh.service_id),
                 "service_name": service.name,
                 "sort": int(sh.sort or 0)}
                for sh, service in rows]


def delete_rhost(session_factory, rhost_id: int) -> bool:
    _clear_tag_order_cache()
    """Remove an rhost row (Block C, C-3). The caller must have checked
    memberships first — this store never cascades a service edit."""
    with session_factory() as s:
        row = s.get(RHostModel, rhost_id)
        if row is None:
            return False
        s.delete(row)
        s.commit()
        return True


def presentation_of(session_factory, rhost: dict) -> dict | None:
    """Read-through (§4.2): presentation fields resolved LIVE from the
    wrapped row; ``None`` = the row is gone (dangling rhost)."""
    if rhost["presentation_kind"] == "legacy_host":
        from app.db import GetDB
        from app.db.models import ProxyHost

        with GetDB() as db:
            host = db.query(ProxyHost).get(rhost["legacy_host_id"])
            if host is None:
                return None
            return {
                "remark": host.remark, "address": host.address,
                "port": host.port, "sni": host.sni, "host": host.host,
                "path": host.path,
                "security": getattr(host.security, "value", host.security),
                "alpn": getattr(host.alpn, "value", host.alpn),
                "fingerprint": getattr(
                    host.fingerprint, "value", host.fingerprint),
                "allowinsecure": host.allowinsecure,
                "is_disabled": bool(host.is_disabled),
                "inbound_tag": host.inbound_tag,
            }
    with session_factory() as s:
        row = s.get(CoreHostModel, rhost["core_host_id"])
        if row is None:
            return None
        extras = dict(row.extras or {})
        return {
            "remark": row.remark, "address": row.address, "port": row.port,
            "sni": row.sni, "host": row.host_header, "path": row.path,
            "security": row.security, "alpn": row.alpn,
            "fingerprint": row.fingerprint,
            "allowinsecure": extras.get("allowinsecure"),
            "is_disabled": bool(extras.get("is_disabled", False)),
            "inbound_tag": row.inbound_tag,
        }


def rhost_effective_disabled(session_factory, rhost: dict,
                             presentation: dict | None = ...) -> bool:
    """An rhost is effectively disabled when it is disabled itself, when
    its presentation row is disabled, or when the row is gone (dangling,
    §4.2). Pass ``presentation`` when already resolved to avoid a re-read."""
    if presentation is ...:
        presentation = presentation_of(session_factory, rhost)
    if rhost["is_disabled"] or presentation is None:
        return True
    return bool(presentation["is_disabled"])


def rhost_view(session_factory, rhost: dict, *, sort: int | None = None) -> dict:
    """The Services-spec host entry, assembled at response time (§4.2)."""
    presentation = presentation_of(session_factory, rhost)
    dangling = presentation is None
    view = {
        "id": rhost["id"],
        "core_id": rhost["core_id"],
        "remark": "" if dangling else presentation["remark"],
        "inbound_tag": rhost["inbound_tag"],
        "inbound_protocol": "",  # spec §4: the client fills this in
        "address": "" if dangling else presentation["address"],
        "port": None if dangling else presentation["port"],
        "is_disabled": rhost_effective_disabled(
            session_factory, rhost, presentation),
        "dangling": dangling,
    }
    if sort is not None:
        view["sort"] = sort
    return view


# --------------------------------------------------------------------- #
# services store + payloads
# --------------------------------------------------------------------- #

def _service_row_dict(row: ServiceModel) -> dict:
    return {
        "id": row.id, "name": row.name, "description": row.description,
        "used_traffic": int(row.used_traffic or 0),
        "lifetime_used_traffic": int(row.lifetime_used_traffic or 0),
        "users_usage": int(row.users_usage or 0),
        "usage_coefficient": float(row.usage_coefficient),
        "subscription_placeholder_settings":
            row.subscription_placeholder_settings or "{}",
        "created_at": row.created_at, "updated_at": row.updated_at,
    }


def get_service(session_factory, service_id: int) -> dict | None:
    with session_factory() as s:
        row = s.get(ServiceModel, service_id)
        return None if row is None else _service_row_dict(row)


def find_service_by_name(session_factory, name: str) -> dict | None:
    with session_factory() as s:
        row = s.execute(select(ServiceModel).where(
            ServiceModel.name == name)).scalar_one_or_none()
        return None if row is None else _service_row_dict(row)


def create_service(session_factory, *, name: str, description: str | None,
                   usage_coefficient: float,
                   subscription_placeholder_settings: str = "{}") -> dict:
    with session_factory() as s:
        row = ServiceModel(
            name=name, description=description,
            usage_coefficient=usage_coefficient,
            subscription_placeholder_settings=subscription_placeholder_settings)
        s.add(row)
        s.commit()
        s.refresh(row)
        return _service_row_dict(row)


def update_service_row(session_factory, service_id: int, fields: dict) -> dict:
    with session_factory() as s:
        row = s.get(ServiceModel, service_id)
        if row is None:
            raise ServiceError(404, "Service not found")
        for key, value in fields.items():
            setattr(row, key, value)
        s.commit()
        s.refresh(row)
        return _service_row_dict(row)


def delete_service_rows(session_factory, service_id: int) -> None:
    with session_factory() as s:
        s.query(ServiceHostModel).filter(
            ServiceHostModel.service_id == service_id).delete(
                synchronize_session=False)
        s.query(ServiceAdminModel).filter(
            ServiceAdminModel.service_id == service_id).delete(
                synchronize_session=False)
        row = s.get(ServiceModel, service_id)
        if row is not None:
            s.delete(row)
        s.commit()


def list_services(session_factory, *, name: str | None = None,
                  offset: int | None = None, limit: int | None = None,
                  only_ids: list[int] | None = None) -> tuple[list[dict], int]:
    with session_factory() as s:
        query = select(ServiceModel)
        if name:
            query = query.where(ServiceModel.name.ilike(f"%{name}%"))
        if only_ids is not None:
            query = query.where(ServiceModel.id.in_(only_ids))
        from sqlalchemy import func

        total = s.execute(
            select(func.count()).select_from(query.subquery())).scalar_one()
        query = query.order_by(ServiceModel.created_at.desc(),
                               ServiceModel.id.desc())
        if offset:
            query = query.offset(offset)
        if limit is not None:
            query = query.limit(limit)
        rows = s.execute(query).scalars().all()
        return [_service_row_dict(r) for r in rows], total


def service_rhosts(session_factory, service_id: int) -> list[dict]:
    """Membership rows ordered by sort (ties: rhost id), each carrying its
    rhost dict + sort. Disabled rhosts are INCLUDED here; derivations and
    payload builders filter on effective-disabled themselves (§1.1)."""
    with session_factory() as s:
        rows = s.execute(
            select(ServiceHostModel, RHostModel)
            .join(RHostModel, RHostModel.id == ServiceHostModel.rhost_id)
            .where(ServiceHostModel.service_id == service_id)
            .order_by(ServiceHostModel.sort, RHostModel.id)
        ).all()
        return [{"rhost": _rhost_row_dict(rh), "sort": int(sh.sort or 0)}
                for sh, rh in rows]


def replace_service_hosts(session_factory, service_id: int,
                          members: list[tuple[int, int]]) -> None:
    _clear_tag_order_cache()
    """members = [(rhost_id, sort)] — full replacement of the membership."""
    with session_factory() as s:
        s.query(ServiceHostModel).filter(
            ServiceHostModel.service_id == service_id).delete(
                synchronize_session=False)
        for rhost_id, sort in members:
            s.add(ServiceHostModel(
                service_id=service_id, rhost_id=rhost_id, sort=int(sort)))
        s.commit()


def service_user_count(service_id: int) -> int:
    """Derived (spec §2.5): legacy users in the service, status != deleted."""
    return service_user_counts([service_id]).get(service_id, 0)


def service_user_counts(service_ids: list[int]) -> dict[int, int]:
    """Batched service_user_count: one grouped query for the whole page
    (the list used to load every member's status row per service)."""
    if not service_ids:
        return {}
    from sqlalchemy import func

    from app.db import GetDB
    from app.db.models import User
    from app.models.user import UserStatus

    with GetDB() as db:
        rows = db.query(User.service_id, func.count(User.id)).filter(
            User.service_id.in_(service_ids),
            User.status != UserStatus.deleted,
        ).group_by(User.service_id).all()
    return {int(sid): int(n) for sid, n in rows}


def service_base_payload(session_factory, service: dict) -> dict:
    return service_base_payloads(session_factory, [service])[0]


def service_base_payloads(session_factory, services: list[dict]) -> list[dict]:
    """Batched list payloads (speed pass): the per-service version cost
    1 + hosts + 1 queries EACH (membership, one presentation read per
    host, one member-status scan) — a 20-service page was ~100 queries.
    This is 3 queries total, identical output."""
    if not services:
        return []
    ids = [s["id"] for s in services]
    with session_factory() as s:
        rows = s.execute(
            select(ServiceHostModel.service_id, RHostModel)
            .join(RHostModel, RHostModel.id == ServiceHostModel.rhost_id)
            .where(ServiceHostModel.service_id.in_(ids))
        ).all()
    members: dict[int, list[dict]] = {sid: [] for sid in ids}
    rhosts: dict[int, dict] = {}
    for service_id, rh in rows:
        d = _rhost_row_dict(rh)
        members[service_id].append(d)
        rhosts[d["id"]] = d
    # Presentation-disabled for every referenced rhost, batched by kind.
    pres_disabled: dict[int, bool | None] = {}
    core_ids = [r["core_host_id"] for r in rhosts.values()
                if r["presentation_kind"] != "legacy_host"
                and r["core_host_id"] is not None]
    legacy_ids = [r["legacy_host_id"] for r in rhosts.values()
                  if r["presentation_kind"] == "legacy_host"
                  and r["legacy_host_id"] is not None]
    core_disabled: dict[int, bool] = {}
    if core_ids:
        with session_factory() as s:
            for row in s.execute(select(CoreHostModel).where(
                    CoreHostModel.id.in_(core_ids))).scalars():
                core_disabled[row.id] = bool(
                    dict(row.extras or {}).get("is_disabled", False))
    legacy_disabled: dict[int, bool] = {}
    if legacy_ids:
        from app.db import GetDB
        from app.db.models import ProxyHost

        with GetDB() as db:
            for host in db.query(ProxyHost).filter(
                    ProxyHost.id.in_(legacy_ids)).all():
                legacy_disabled[host.id] = bool(host.is_disabled)
    for r in rhosts.values():
        if r["presentation_kind"] == "legacy_host":
            pres_disabled[r["id"]] = legacy_disabled.get(r["legacy_host_id"])
        else:
            pres_disabled[r["id"]] = core_disabled.get(r["core_host_id"])
    user_counts = service_user_counts(ids)
    out = []
    for service in services:
        host_count = sum(
            1 for r in members[service["id"]]
            if not r["is_disabled"] and pres_disabled.get(r["id"]) is False)
        out.append({
            "id": service["id"],
            "name": service["name"],
            "description": service["description"],
            "usage_coefficient": service["usage_coefficient"],
            "used_traffic": service["used_traffic"],
            "lifetime_used_traffic": service["lifetime_used_traffic"],
            "host_count": host_count,
            "user_count": user_counts.get(service["id"], 0),
            "has_hosts": host_count > 0,
            "broken": host_count == 0,
        })
    return out


def enabled_inbound_tags(session_factory, service_id: int) -> set[tuple[str, str]]:
    """{(core_id, inbound_tag)} of the service's EFFECTIVE hosts — the set
    whose change triggers a member refresh (§1.6 / spec §5.2)."""
    tags: set[tuple[str, str]] = set()
    for member in service_rhosts(session_factory, service_id):
        rhost = member["rhost"]
        if not rhost_effective_disabled(session_factory, rhost):
            tags.add((rhost["core_id"], rhost["inbound_tag"]))
    return tags


# --------------------------------------------------------------------- #
# service_admins links (§1.3)
# --------------------------------------------------------------------- #

_LINK_DEFAULTS = {
    "used_traffic": 0, "lifetime_used_traffic": 0, "created_traffic": 0,
    "deleted_users_usage": 0, "data_limit": None,
    "traffic_limit_mode": "used_traffic", "show_user_traffic": True,
    "users_limit": None, "delete_user_usage_limit_enabled": False,
    "delete_user_usage_limit": None, "usage_coefficient": None,
}


def _link_row_dict(row: ServiceAdminModel) -> dict:
    return {
        "admin_id": row.admin_id, "service_id": row.service_id,
        "used_traffic": int(row.used_traffic or 0),
        "lifetime_used_traffic": int(row.lifetime_used_traffic or 0),
        "created_traffic": int(row.created_traffic or 0),
        "deleted_users_usage": int(row.deleted_users_usage or 0),
        "data_limit": row.data_limit,
        "traffic_limit_mode": row.traffic_limit_mode,
        "show_user_traffic": bool(row.show_user_traffic),
        "users_limit": row.users_limit,
        "delete_user_usage_limit_enabled":
            bool(row.delete_user_usage_limit_enabled),
        "delete_user_usage_limit": row.delete_user_usage_limit,
        "usage_coefficient": row.usage_coefficient,
    }


def get_link(session_factory, admin_id: int, service_id: int) -> dict | None:
    with session_factory() as s:
        row = s.get(ServiceAdminModel, (admin_id, service_id))
        return None if row is None else _link_row_dict(row)


# --------------------------------------------------------------------- #
# batched read helpers for list pages (speed pass — one query per page
# instead of one per row; outputs identical to the single-row reads)
# --------------------------------------------------------------------- #

def service_names(session_factory, service_ids: list[int]) -> dict[int, str]:
    ids = [i for i in dict.fromkeys(service_ids) if i is not None]
    if not ids:
        return {}
    with session_factory() as s:
        return {row.id: row.name for row in s.execute(
            select(ServiceModel).where(ServiceModel.id.in_(ids))).scalars()}


def service_host_orders(session_factory,
                        service_ids: list[int]) -> dict[int, dict[str, int]]:
    """{service_id: {rhost_id: sort}} for many services in one query —
    the batched form of service_rhosts' sort projection."""
    ids = [i for i in dict.fromkeys(service_ids) if i is not None]
    if not ids:
        return {}
    out: dict[int, dict[str, int]] = {sid: {} for sid in ids}
    with session_factory() as s:
        rows = s.execute(
            select(ServiceHostModel.service_id, ServiceHostModel.rhost_id,
                   ServiceHostModel.sort)
            .join(RHostModel, RHostModel.id == ServiceHostModel.rhost_id)
            .where(ServiceHostModel.service_id.in_(ids))
            .order_by(ServiceHostModel.sort, RHostModel.id)
        ).all()
    for service_id, rhost_id, sort in rows:
        out[service_id][str(rhost_id)] = int(sort or 0)
    return out


def traffic_visibility(session_factory,
                       pairs: list[tuple[int, int]]) -> dict[tuple[int, int], bool]:
    """{(admin_id, service_id): show_user_traffic} — missing link = True,
    exactly like the per-user _user_traffic_visible read."""
    wanted = [p for p in dict.fromkeys(pairs)
              if p[0] is not None and p[1] is not None]
    if not wanted:
        return {}
    admin_ids = list({p[0] for p in wanted})
    service_ids = list({p[1] for p in wanted})
    found: dict[tuple[int, int], bool] = {}
    with session_factory() as s:
        for row in s.execute(select(ServiceAdminModel).where(
                ServiceAdminModel.admin_id.in_(admin_ids),
                ServiceAdminModel.service_id.in_(service_ids))).scalars():
            found[(row.admin_id, row.service_id)] = bool(row.show_user_traffic)
    return {p: found.get(p, True) for p in wanted}


def list_links(session_factory, service_id: int) -> list[dict]:
    with session_factory() as s:
        rows = s.execute(select(ServiceAdminModel).where(
            ServiceAdminModel.service_id == service_id)).scalars().all()
        return [_link_row_dict(r) for r in rows]


def admin_service_ids(session_factory, admin_id: int) -> list[int]:
    with session_factory() as s:
        return list(s.execute(select(ServiceAdminModel.service_id).where(
            ServiceAdminModel.admin_id == admin_id)).scalars().all())


def upsert_link(session_factory, admin_id: int, service_id: int,
                fields: dict | None = None) -> dict:
    """Create-with-defaults or update the link (the §1.7 sync upsert)."""
    with session_factory() as s:
        row = s.get(ServiceAdminModel, (admin_id, service_id))
        if row is None:
            row = ServiceAdminModel(
                admin_id=admin_id, service_id=service_id, **_LINK_DEFAULTS)
            s.add(row)
        for key, value in (fields or {}).items():
            if key in _LINK_DEFAULTS or key in (
                    "used_traffic", "lifetime_used_traffic", "created_traffic",
                    "deleted_users_usage"):
                setattr(row, key, value)
        s.commit()
        s.refresh(row)
        return _link_row_dict(row)


def replace_service_admins(session_factory, service_id: int,
                           admin_ids: list[int]) -> None:
    """Endpoint #4 re-sync: removed admins' link rows are DELETED (their
    per-service counters are lost — spec behaviour, kept); added admins
    get fresh default links."""
    wanted = set(admin_ids)
    with session_factory() as s:
        rows = s.execute(select(ServiceAdminModel).where(
            ServiceAdminModel.service_id == service_id)).scalars().all()
        for row in rows:
            if row.admin_id not in wanted:
                s.delete(row)
        existing = {r.admin_id for r in rows}
        for admin_id in wanted - existing:
            s.add(ServiceAdminModel(
                admin_id=admin_id, service_id=service_id, **_LINK_DEFAULTS))
        s.commit()


def link_payload(session_factory, link: dict) -> dict:
    """The spec §4 admin-link entry (username resolved from legacy)."""
    username = legacy_admin_username(link["admin_id"])
    return {
        "id": link["admin_id"],
        "username": username,
        "used_traffic": link["used_traffic"],
        "lifetime_used_traffic": link["lifetime_used_traffic"],
        "traffic_limit_mode": link["traffic_limit_mode"],
        "data_limit": link["data_limit"],
        "created_traffic": link["created_traffic"],
        "show_user_traffic": link["show_user_traffic"],
        "users_limit": link["users_limit"],
        "delete_user_usage_limit_enabled":
            link["delete_user_usage_limit_enabled"],
        "delete_user_usage_limit": link["delete_user_usage_limit"],
        "deleted_users_usage": link["deleted_users_usage"],
        "usage_coefficient": link["usage_coefficient"],
    }


def legacy_admin_username(admin_id: int) -> str | None:
    from app.db import GetDB
    from app.db.models import Admin

    with GetDB() as db:
        admin = db.query(Admin).get(admin_id)
        return None if admin is None else admin.username


def legacy_admin_usernames(admin_ids: list[int]) -> dict[int, str]:
    from app.db import GetDB
    from app.db.models import Admin

    if not admin_ids:
        return {}
    with GetDB() as db:
        rows = db.query(Admin.id, Admin.username).filter(
            Admin.id.in_(admin_ids)).all()
    return {row_id: username for row_id, username in rows}


def service_detail_payload(session_factory, service: dict) -> dict:
    payload = service_base_payload(session_factory, service)
    links = list_links(session_factory, service["id"])
    usernames = legacy_admin_usernames([l["admin_id"] for l in links])
    admins = []
    for link in sorted(links, key=lambda l: usernames.get(l["admin_id"]) or ""):
        if link["admin_id"] not in usernames:
            continue  # deleted admins are excluded (spec §4 #3)
        entry = link_payload(session_factory, link)
        admins.append(entry)
    members = service_rhosts(session_factory, service["id"])
    hosts = []
    host_ids = []
    for member in members:
        host_ids.append(member["rhost"]["id"])
        view = rhost_view(session_factory, member["rhost"],
                          sort=member["sort"])
        if not view["is_disabled"]:
            hosts.append(view)
    payload.update({
        "users_usage": service["users_usage"],
        "subscription_placeholder_settings":
            service["subscription_placeholder_settings"],
        "admins": admins,
        "hosts": hosts,
        "admin_ids": [l["admin_id"] for l in links
                      if l["admin_id"] in usernames],
        "host_ids": host_ids,
    })
    return payload


# --------------------------------------------------------------------- #
# Counter writers (§1.5 — one writer per counter, O-5)
# --------------------------------------------------------------------- #

def accrue_fold_deltas(runtime, per_user_billing: dict[int, int]) -> list:
    """Sole writer of the fold-driven counters. Called from
    ``usage_recorder.record_once`` ONLY, with the billing-axis bytes of
    the users whose fold unit SUCCEEDED in this pass — a failed user's
    bytes never reach this function, so service/link counters always
    equal the sum of their folded member counters (R-DP4).

    S-4 composition: Δ(u) = round(B_u × coeff_eff), applied exactly once
    on the billing axis; coeff_eff = the link override when set, else
    the service coefficient. The global KV coefficients are already
    inside B_u and are never re-applied here.
    Returns the (admin_id, service_id) pairs that accrued (reconcile
    trigger (a) is the caller's job)."""
    if not per_user_billing:
        return []
    sf = runtime.session_factory
    with sf() as s:
        names = dict(s.execute(
            select(UserModel.id, UserModel.username).where(
                UserModel.id.in_(list(per_user_billing)))).all())
    from app.db import GetDB
    from app.db.models import User as LegacyUser

    attribution: dict[int, tuple[int, int | None]] = {}
    with GetDB() as db:
        for platform_id, username in names.items():
            legacy = db.query(LegacyUser).filter(
                LegacyUser.username == username).one_or_none()
            if legacy is None or legacy.service_id is None:
                continue
            if getattr(legacy.status, "value", legacy.status) == "deleted":
                continue
            attribution[platform_id] = (legacy.service_id, legacy.admin_id)
    if not attribution:
        return []

    touched: set[tuple[int, int]] = set()
    with sf() as s:
        for platform_id, billed in per_user_billing.items():
            target = attribution.get(platform_id)
            if target is None or not billed:
                continue
            service_id, admin_id = target
            service = s.get(ServiceModel, service_id)
            if service is None:
                continue
            link = None
            if admin_id is not None:
                link = s.get(ServiceAdminModel, (admin_id, service_id))
            coeff = service.usage_coefficient
            if link is not None and link.usage_coefficient is not None:
                coeff = link.usage_coefficient
            delta = round(int(billed) * float(coeff))
            if delta == 0:
                continue
            service.used_traffic = int(service.used_traffic or 0) + delta
            service.lifetime_used_traffic = (
                int(service.lifetime_used_traffic or 0) + delta)
            service.users_usage = int(service.users_usage or 0) + delta
            if link is not None:
                link.used_traffic = int(link.used_traffic or 0) + delta
                link.lifetime_used_traffic = (
                    int(link.lifetime_used_traffic or 0) + delta)
                touched.add((admin_id, service_id))
        s.commit()
    return sorted(touched)


def accrue_created_traffic(session_factory, admin_id: int, service_id: int,
                           amount: int) -> None:
    """Sole writer of ``service_admins.created_traffic`` accrual. Called
    only from the create/reset/bulk funnels (§1.5); a missing link is a
    no-op (the admin is not assigned to the service)."""
    if not amount:
        return
    with session_factory() as s:
        link = s.get(ServiceAdminModel, (admin_id, service_id))
        if link is None:
            return
        link.created_traffic = int(link.created_traffic or 0) + int(amount)
        s.commit()


def record_deleted_user_credit(session_factory, *, admin_id: int | None,
                               service_id: int | None, credit: int) -> bool:
    """Sole writer of ``service_admins.deleted_users_usage``. The caller
    (the delete funnel, §2.5) owns the exactly-once property; this adds
    the credit to the owner's link when one exists."""
    if admin_id is None or service_id is None:
        return False
    with session_factory() as s:
        link = s.get(ServiceAdminModel, (admin_id, service_id))
        if link is None:
            return False
        link.deleted_users_usage = (
            int(link.deleted_users_usage or 0) + int(credit or 0))
        s.commit()
        return True


def reset_service_usage(session_factory, service_id: int) -> None:
    """Sole writer of the reset (endpoint #6, §1.5): service used/users
    counters and every link's used_traffic → 0. lifetime_*, created and
    deleted counters are NEVER reset (spec §5.3)."""
    with session_factory() as s:
        service = s.get(ServiceModel, service_id)
        if service is None:
            raise ServiceError(404, "Service not found")
        service.used_traffic = 0
        service.users_usage = 0
        for link in s.execute(select(ServiceAdminModel).where(
                ServiceAdminModel.service_id == service_id)).scalars():
            link.used_traffic = 0
        s.commit()


def reset_deleted_users_usage(session_factory, admin_id: int,
                              service_id: int | None) -> None:
    """The Admins-tab 'Reset deleted usage' action (rides the admin API,
    as in Rebecca): one link when service_id is given, else all of the
    admin's links."""
    with session_factory() as s:
        query = select(ServiceAdminModel).where(
            ServiceAdminModel.admin_id == admin_id)
        if service_id is not None:
            query = query.where(ServiceAdminModel.service_id == service_id)
        for link in s.execute(query).scalars():
            link.deleted_users_usage = 0
        s.commit()


# --------------------------------------------------------------------- #
# The service reconcile (§1.4) — sole writer of the service marker
# --------------------------------------------------------------------- #

def _member_snapshot(admin_id: int, service_id: int) -> list[dict]:
    from app.db import GetDB
    from app.db.models import User

    with GetDB() as db:
        rows = db.query(User).filter(
            User.service_id == service_id, User.admin_id == admin_id).all()
        return [{
            "id": u.id, "username": u.username,
            "marked": u.service_limit_disabled_at is not None,
        } for u in rows
            if getattr(u.status, "value", u.status) != "deleted"]


def _admin_flag(admin_id: int) -> bool:
    from app.db import GetDB
    from app.db.models import Admin

    with GetDB() as db:
        admin = db.query(Admin).get(admin_id)
        return bool(admin is not None and admin.use_service_limits)


def _set_member_markers(usernames: list[str], marked: bool) -> None:
    from app.db import GetDB
    from app.db.models import User

    stamp = datetime.utcnow() if marked else None
    with GetDB() as db:
        for username in usernames:
            user = db.query(User).filter(User.username == username).one_or_none()
            if user is not None:
                user.service_limit_disabled_at = stamp
        db.commit()


def _legacy_user_by_username(username: str):
    from app.db import GetDB
    from app.db.models import User

    with GetDB() as db:
        user = db.query(User).filter(User.username == username).one_or_none()
        if user is not None:
            # provisioning.sync_user reads these relationships after the
            # expunge — load them now or the lazy loads detach-fail.
            _ = user.admin
            for proxy in user.proxies:
                _ = proxy.excluded_inbounds
            db.expunge(user)
        return user


async def reconcile_service_link(runtime, admin_id: int, service_id: int) -> None:
    """§1.4: set/clear ``service_limit_disabled_at`` on the link's member
    users per the mode-aware effective usage vs the link ``data_limit``.

    Idempotent — a legacy write + bridge re-sync happens only for users
    whose marker actually changes. The marker is an INPUT to the §0.3
    decision inside ``sync_grants_enabled``; this function never touches
    account rows or the other reconciler's marker (R-DP2)."""
    from app.platform import provisioning

    flag = await asyncio.to_thread(_admin_flag, admin_id)
    link = await asyncio.to_thread(
        get_link, runtime.session_factory, admin_id, service_id)
    members = await asyncio.to_thread(_member_snapshot, admin_id, service_id)
    if not members:
        return
    if not flag or link is None or link["data_limit"] is None:
        target = False
    else:
        effective = (link["used_traffic"]
                     if link["traffic_limit_mode"] == "used_traffic"
                     else link["created_traffic"])
        target = effective >= link["data_limit"]
    changed = [m for m in members if m["marked"] != target]
    if not changed:
        return
    await asyncio.to_thread(
        _set_member_markers, [m["username"] for m in changed], target)
    for member in changed:
        user = await asyncio.to_thread(
            _legacy_user_by_username, member["username"])
        if user is not None:
            await provisioning.sync_user(runtime, user, None)
            # The bridge skips the legacy xray driver: a marker flip
            # must also reach the RUNNING legacy core, or a suspended
            # member keeps connecting (and a revived one stays dead)
            # there until a manual restart. Best-effort, like the
            # §1.2 funnel's push.
            await asyncio.to_thread(_push_legacy_xray, user)


def _push_legacy_xray(user) -> None:
    from app.db import crud

    crud.push_legacy_xray_user(user)


# --------------------------------------------------------------------- #
# Admin auth gate (§1.7) + admin-payload link sync (§1.7)
# --------------------------------------------------------------------- #

def validate_admin_auth_allowed(session_factory, dbadmin) -> str | None:
    """Rebecca's ValidateAuthAllowed mapped onto Zagros governance
    (seam §1.7). Returns the refusal detail or None when auth is allowed.
    Sudo bypasses (the caller checks)."""
    if not bool(getattr(dbadmin, "use_service_limits", False)):
        limit = getattr(dbadmin, "traffic_consume_limit", None)
        if limit is None:
            return None
        from app.db import GetDB, crud

        with GetDB() as db:
            lifetime = crud.admin_lifetime_usage(db, dbadmin.id)
        return "admin data limit is exhausted" if lifetime >= limit else None
    # flag = 1: refused when ANY used_traffic-mode link is exhausted.
    if session_factory is None:
        return None  # platform layer down — links cannot be evaluated
    with session_factory() as s:
        links = s.execute(select(ServiceAdminModel).where(
            ServiceAdminModel.admin_id == dbadmin.id)).scalars().all()
        for link in links:
            if (link.traffic_limit_mode == "used_traffic"
                    and link.data_limit is not None
                    and int(link.used_traffic or 0) >= link.data_limit):
                return "admin data limit is exhausted"
    return None


def platform_runtime():
    """The live platform runtime, or None when the platform layer is
    disabled (minimal installs / legacy-only tests)."""
    try:
        import app as _app

        return getattr(_app.app.state, "zagros", None)
    except Exception:  # noqa: BLE001
        return None


def platform_session_factory():
    """The live runtime's session factory, or None when unavailable."""
    runtime = platform_runtime()
    return None if runtime is None else runtime.session_factory


def validate_link_fields(fields: dict, *, target_admin) -> dict:
    """Endpoint #7's field validation, shared by the endpoint and the
    admin-payload sync (§1.7). ``target_admin`` is the legacy Admin row
    the link belongs to (the delete-cap AND reads its permissions)."""
    from app import admin_permissions as _perms

    out: dict[str, Any] = {}
    if "traffic_limit_mode" in fields:
        mode = fields["traffic_limit_mode"]
        if mode not in ("used_traffic", "created_traffic"):
            raise ServiceError(
                400, "traffic_limit_mode must be 'used_traffic' or "
                     "'created_traffic'")
        out["traffic_limit_mode"] = mode
    for key in ("data_limit", "delete_user_usage_limit"):
        if key in fields:
            value = fields[key]
            if value is not None:
                try:
                    value = int(round(float(value)))
                except (TypeError, ValueError):
                    raise ServiceError(
                        400, f"{key} must be an integer") from None
                if value < 0:
                    raise ServiceError(400, f"{key} must not be negative")
            out[key] = value
    if "users_limit" in fields:
        value = fields["users_limit"]
        if value is not None:
            try:
                value = int(round(float(value)))
            except (TypeError, ValueError):
                raise ServiceError(
                    400, "users_limit must be an integer") from None
            if value < 0:
                raise ServiceError(400, "users_limit must not be negative")
        out["users_limit"] = value
    if "show_user_traffic" in fields:
        out["show_user_traffic"] = bool(fields["show_user_traffic"])
    if "delete_user_usage_limit_enabled" in fields:
        enabled = bool(fields["delete_user_usage_limit_enabled"])
        # ANDed with the target admin's users.delete permission (spec §4
        # #7): silently stored as false when they cannot delete users.
        # Zagros' matrix has no granular delete permission; section
        # "users" at edit level is the delete-capable level (sudo bypasses).
        can_delete = target_admin is not None and (
            bool(getattr(target_admin, "is_sudo", False)) or _perms.allows(
                getattr(target_admin, "permissions", None), "users", "edit"))
        out["delete_user_usage_limit_enabled"] = bool(enabled and can_delete)
    if "usage_coefficient" in fields:
        out["usage_coefficient"] = validate_coefficient(
            fields["usage_coefficient"], allow_none=True)
    return out
