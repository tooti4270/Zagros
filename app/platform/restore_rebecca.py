"""Apply the Rebecca-shaped half of an import: services and everything
that hangs off them.

The generic pipeline (``LegacyImportService`` + ``legacy_import``) moves
users/proxies/hosts/admins as flat rows. Rebecca's model is a graph on top
of those rows, and Zagros mirrors it (services / service_hosts over rhosts
/ service_admins links, ``users.service_id``, next plans) — so a Rebecca
import that stops at flat rows would hand the operator 500 users with no
service, no reseller assignment and no queued renewals. This module
rebuilds the graph, in dependency order:

1. legacy admins (authentication reads the legacy table; the platform
   mirror alone cannot sign anyone in, and service links key on the
   legacy admin id),
2. services (platform store, idempotent by name),
3. legacy host rows + their rhost wraps,
4. service↔host memberships and service↔admin links (merge, never
   replace — re-importing must not drop what the operator added since),
5. per-user assignment (service, owning admin, on-hold state, credential
   key, contact fields) and queued next plans.

It runs AFTER inbound materialization in the API layer: materializing a
fresh inbound rewrites that tag's legacy host rows, so binding rhosts
before it would wrap rows that are about to be replaced.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)


def _as_dt(value: Any) -> datetime | None:
    if value in (None, "", 0):
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo:
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        pass
    try:
        return datetime.utcfromtimestamp(int(float(text)))
    except (ValueError, OSError, OverflowError):
        return None


def _epoch_dt(value: Any) -> datetime | None:
    try:
        epoch = int(value)
    except (TypeError, ValueError):
        return None
    if epoch <= 0:
        return None
    return datetime.utcfromtimestamp(epoch)


def apply_rebecca_extras(snapshot, *, session_factory, legacy_session_factory,
                         dry_run: bool = False) -> dict[str, Any]:
    """Rebuild services/links/assignments from *snapshot*.

    Returns counts + warnings + steps for the restore report. With
    ``dry_run`` nothing is written; counts describe what WOULD be created
    (existing objects are counted separately so the preview is honest
    about a re-import).
    """
    report: dict[str, Any] = {"counts": {}, "warnings": [], "steps": []}
    counts = report["counts"]
    warnings = report["warnings"]

    services = list(getattr(snapshot, "services", None) or [])
    service_hosts = list(getattr(snapshot, "service_hosts", None) or [])
    service_admins = list(getattr(snapshot, "service_admins", None) or [])
    next_plans = list(getattr(snapshot, "next_plans", None) or [])
    if not (services or service_hosts or service_admins or next_plans
            or snapshot.admins):
        return report
    if session_factory is None or legacy_session_factory is None:
        warnings.append(
            "services/admin assignments were NOT applied — a store is "
            "unreachable from here")
        return report

    from app.db.models import Admin, NextPlan, ProxyHost, User
    from app.platform import services as svc

    # ---- 1. legacy admins ------------------------------------------- #
    legacy_admin_ids: dict[str, int] = {}
    created_admins = existing_admins = 0
    with legacy_session_factory() as db:
        by_lower = {str(name).lower(): aid for aid, name in
                    db.query(Admin.id, Admin.username).all()}
        for entry in snapshot.admins:
            username = str(entry.get("username") or "").strip()
            if not username:
                continue
            if username.lower() in by_lower:
                legacy_admin_ids[username] = by_lower[username.lower()]
                existing_admins += 1
                continue
            created_admins += 1
            if dry_run:
                continue
            from app.persistence.migration import _admin_hash_for

            password_hash = _admin_hash_for({
                "password_hash": entry.get("hashed_password") or "",
                "generated_password": entry.get("generated_password"),
            })
            if password_hash is None:
                warnings.append(
                    f"admin '{username}': password hash is not verifiable "
                    "and no generated password was provided — admin skipped")
                created_admins -= 1
                continue
            expire_at = _epoch_dt(entry.get("expire"))
            if str(entry.get("status") or "active") != "active" \
                    and expire_at is None:
                # Zagros has no admin status column; an expired account is
                # the reversible equivalent of Rebecca's disabled admin.
                expire_at = datetime(2020, 1, 1)
                warnings.append(
                    f"admin '{username}' was disabled in Rebecca — "
                    "imported expired; clear the expiry to re-enable")
            row = Admin(
                username=username,
                hashed_password=password_hash,
                is_sudo=bool(entry.get("is_sudo")),
                telegram_id=entry.get("telegram_id"),
                created_at=_as_dt(entry.get("created_at")) or datetime.utcnow(),
                users_usage=int(entry.get("users_usage") or 0),
                max_users=entry.get("max_users") or None,
                expire_at=expire_at,
                traffic_alloc_limit=entry.get("traffic_alloc_limit"),
                traffic_consume_limit=entry.get("traffic_consume_limit"),
                use_service_limits=bool(entry.get("use_service_limits")),
            )
            db.add(row)
            db.flush()
            legacy_admin_ids[username] = row.id
            by_lower[username.lower()] = row.id
        if not dry_run:
            db.commit()
    counts["legacy_admins_created"] = created_admins
    counts["legacy_admins_existing"] = existing_admins

    # ---- 2. services -------------------------------------------------- #
    service_ids: dict[Any, int] = {}  # source id -> platform id
    created_services = existing_services = 0
    for entry in services:
        existing = svc.find_service_by_name(session_factory, entry["name"])
        if existing is not None:
            existing_services += 1
            service_ids[entry.get("id")] = existing["id"]
            if not dry_run:
                svc.update_service_row(session_factory, existing["id"], {
                    "description": entry.get("description"),
                    "usage_coefficient": entry.get("usage_coefficient") or 1.0,
                    "subscription_placeholder_settings":
                        entry.get("subscription_placeholder_settings") or "{}",
                    # counters only ever rise (re-import must not rewind)
                    "used_traffic": max(existing["used_traffic"],
                                        int(entry.get("used_traffic") or 0)),
                    "lifetime_used_traffic": max(
                        existing["lifetime_used_traffic"],
                        int(entry.get("lifetime_used_traffic") or 0)),
                    "users_usage": max(existing["users_usage"],
                                       int(entry.get("users_usage") or 0)),
                })
            continue
        created_services += 1
        if dry_run:
            continue
        created = svc.create_service(
            session_factory, name=entry["name"],
            description=entry.get("description"),
            usage_coefficient=entry.get("usage_coefficient") or 1.0,
            subscription_placeholder_settings=
            entry.get("subscription_placeholder_settings") or "{}")
        service_ids[entry.get("id")] = created["id"]
        if entry.get("used_traffic") or entry.get("lifetime_used_traffic") \
                or entry.get("users_usage"):
            svc.update_service_row(session_factory, created["id"], {
                "used_traffic": int(entry.get("used_traffic") or 0),
                "lifetime_used_traffic":
                    int(entry.get("lifetime_used_traffic") or 0),
                "users_usage": int(entry.get("users_usage") or 0),
            })
    counts["services_created"] = created_services
    counts["services_existing"] = existing_services
    if services:
        report["steps"].append(
            f"{created_services} service(s) "
            + ("would be created" if dry_run else "created")
            + (f", {existing_services} already present"
               if existing_services else ""))

    # ---- 3. legacy hosts + rhosts ------------------------------------- #
    from app.models.proxy import (ProxyHostALPN, ProxyHostFingerprint,
                                  ProxyHostSecurity)

    def _enum(enum_cls, value, fallback):
        try:
            return enum_cls(str(value))
        except (ValueError, TypeError):
            return fallback

    host_ids: dict[Any, int] = {}  # source host id -> legacy host id
    rhost_ids: dict[Any, int] = {}  # source host id -> rhost id
    created_hosts = 0
    with legacy_session_factory() as db:
        from app.db.crud import get_or_create_inbound

        existing_hosts = {}
        for row in db.query(ProxyHost).all():
            existing_hosts.setdefault(
                (row.inbound_tag, row.remark, row.address, row.port), row.id)
        for host in snapshot.hosts:
            tag = str(host.get("inbound_tag") or "").strip()
            if not tag:
                continue
            key = (tag, str(host.get("remark") or "")[:256],
                   str(host.get("address") or "{SERVER_IP}")[:256],
                   host.get("port"))
            if key in existing_hosts:
                host_ids[host.get("id")] = existing_hosts[key]
                continue
            created_hosts += 1
            if dry_run:
                continue
            inbound = get_or_create_inbound(db, tag)
            # get_or_create_inbound seeds a pristine default host; once a
            # real imported host lands on the tag, that default would add
            # a bogus {SERVER_IP} link to every subscription. Drop it —
            # unless a service already wraps it (then it is the
            # operator's, not a seed).
            for seed in list(inbound.hosts):
                if seed.address == "{SERVER_IP}" and "Zagros" in (seed.remark or ""):
                    from app.persistence.models import RHostModel

                    with session_factory() as s:
                        wrapped = s.query(RHostModel).filter_by(
                            legacy_host_id=seed.id).first()
                    if wrapped is None:
                        existing_hosts.pop(
                            (seed.inbound_tag, seed.remark, seed.address,
                             seed.port), None)
                        inbound.hosts.remove(seed)
                        db.delete(seed)
                        # commit: the next INSERT may reuse the seed's id,
                        # and the identity map must not still hold it
                        db.commit()
            db.flush()
            row = ProxyHost(
                remark=key[1], address=key[2], port=host.get("port"),
                path=host.get("path"), sni=host.get("sni"),
                host=host.get("host"),
                security=_enum(ProxyHostSecurity, host.get("security"),
                               ProxyHostSecurity.inbound_default),
                alpn=_enum(ProxyHostALPN, host.get("alpn"), ProxyHostALPN.none),
                fingerprint=_enum(ProxyHostFingerprint,
                                  host.get("fingerprint"),
                                  ProxyHostFingerprint.none),
                inbound=inbound,
                allowinsecure=bool(host.get("allowinsecure")),
                is_disabled=bool(host.get("is_disabled")),
                mux_enable=bool(host.get("mux_enable")),
                fragment_setting=host.get("fragment_setting"),
                noise_setting=host.get("noise_setting"),
                random_user_agent=bool(host.get("random_user_agent")),
                use_sni_as_host=bool(host.get("use_sni_as_host")),
            )
            db.add(row)
            db.flush()
            host_ids[host.get("id")] = row.id
            existing_hosts[key] = row.id
        if not dry_run:
            db.commit()
    counts["legacy_hosts_created"] = created_hosts
    if not dry_run:
        host_disabled = {h.get("id"): bool(h.get("is_disabled"))
                         for h in snapshot.hosts}
        for source_host_id, legacy_host_id in host_ids.items():
            try:
                rhost = svc.bind_rhost(session_factory, core_id="xray",
                                       legacy_host_id=legacy_host_id)
            except Exception as exc:  # noqa: BLE001 — one host ≠ whole import
                warnings.append(
                    f"host #{source_host_id} could not be bound for "
                    f"services: {exc}")
                continue
            rhost_ids[source_host_id] = rhost["id"]
            if host_disabled.get(source_host_id) and not rhost["is_disabled"]:
                svc.set_rhost_disabled(session_factory, rhost["id"], True)

    # ---- 4. memberships + admin links --------------------------------- #
    memberships = 0
    if not dry_run:
        wanted: dict[int, list[tuple[int, int]]] = {}
        for link in service_hosts:
            service_id = service_ids.get(link.get("service_id"))
            rhost_id = rhost_ids.get(link.get("host_id"))
            if service_id and rhost_id:
                wanted.setdefault(service_id, []).append(
                    (rhost_id, int(link.get("sort") or 0)))
        for service_id, members in wanted.items():
            current = {m["rhost"]["id"]: m["sort"]
                       for m in svc.service_rhosts(session_factory, service_id)}
            merged = dict(current)
            for rhost_id, sort in members:
                if rhost_id not in merged:
                    merged[rhost_id] = sort
                    memberships += 1
            if len(merged) != len(current):
                svc.replace_service_hosts(
                    session_factory, service_id, sorted(merged.items()))
    else:
        memberships = len(service_hosts)
    counts["service_host_links"] = memberships

    links = 0
    for link in service_admins:
        service_id = service_ids.get(link.get("service_id"))
        admin_id = legacy_admin_ids.get(link.get("admin_username") or "")
        if dry_run:
            links += 1
            continue
        if not service_id or not admin_id:
            warnings.append(
                f"service link for admin '{link.get('admin_username')}' "
                "could not be rebuilt (admin or service missing)")
            continue
        current = svc.get_link(session_factory, admin_id, service_id) or {}
        svc.upsert_link(session_factory, admin_id, service_id, {
            "used_traffic": max(int(current.get("used_traffic") or 0),
                                int(link.get("used_traffic") or 0)),
            "lifetime_used_traffic": max(
                int(current.get("lifetime_used_traffic") or 0),
                int(link.get("lifetime_used_traffic") or 0)),
            "created_traffic": max(int(current.get("created_traffic") or 0),
                                   int(link.get("created_traffic") or 0)),
            "deleted_users_usage": max(
                int(current.get("deleted_users_usage") or 0),
                int(link.get("deleted_users_usage") or 0)),
            "data_limit": link.get("data_limit"),
            "traffic_limit_mode": link.get("traffic_limit_mode")
                                  or "used_traffic",
            "show_user_traffic": bool(link.get("show_user_traffic", True)),
            "users_limit": link.get("users_limit"),
            "delete_user_usage_limit_enabled":
                bool(link.get("delete_user_usage_limit_enabled")),
            "delete_user_usage_limit": link.get("delete_user_usage_limit"),
            "usage_coefficient": link.get("usage_coefficient"),
        })
        links += 1
    counts["service_admin_links"] = links

    # ---- 5. per-user assignment + next plans --------------------------- #
    assigned = planned = 0
    plans_by_user: dict[Any, list[dict[str, Any]]] = {}
    for plan in next_plans:
        plans_by_user.setdefault(plan.get("user_id"), []).append(plan)
    with legacy_session_factory() as db:
        users_by_lower = {str(u.username).lower(): u
                          for u in db.query(User).all()}
        for entry in snapshot.users:
            row = users_by_lower.get(str(entry.get("username") or "").lower())
            if dry_run:
                # Preview runs BEFORE the users are written, so count from
                # the snapshot, not from rows that do not exist yet.
                assigned += 1 if entry.get("service_id") is not None else 0
                planned += len(plans_by_user.get(entry.get("id")) or [])
                continue
            if row is None:
                continue
            service_id = service_ids.get(entry.get("service_id"))
            if entry.get("service_id") is not None and service_id is None \
                    and not dry_run:
                warnings.append(
                    f"user '{entry.get('username')}': its Rebecca service "
                    "was not imported — user left without a service")
            if service_id is not None:
                row.service_id = service_id
                assigned += 1
            admin_id = legacy_admin_ids.get(entry.get("admin_username") or "")
            if admin_id is not None:
                row.admin_id = admin_id
            if entry.get("credential_key"):
                row.credential_key = entry["credential_key"]
            if entry.get("on_hold_expire_duration") is not None:
                row.on_hold_expire_duration = \
                    entry["on_hold_expire_duration"]
            if entry.get("on_hold_timeout") is not None:
                row.on_hold_timeout = _as_dt(entry["on_hold_timeout"])
            if entry.get("auto_delete_in_days") is not None:
                row.auto_delete_in_days = entry["auto_delete_in_days"]
            if entry.get("telegram_id") is not None:
                row.telegram_id = str(entry["telegram_id"])[:64]
            if entry.get("contact_number") is not None:
                row.contact_number = str(entry["contact_number"])[:64]
            if entry.get("sub_revoked_at") is not None:
                row.sub_revoked_at = _as_dt(entry["sub_revoked_at"])
            plans = plans_by_user.get(entry.get("id")) or []
            if plans:
                # Replace the queue wholesale: the source queue is the
                # truth, and re-importing must not stack duplicates.
                db.query(NextPlan).filter(
                    NextPlan.user_id == row.id).delete(
                        synchronize_session=False)
                for plan in sorted(plans, key=lambda p: p.get("position") or 0):
                    db.add(NextPlan(
                        user_id=row.id,
                        data_limit=int(plan.get("data_limit") or 0),
                        expire=plan.get("expire"),
                        add_remaining_traffic=
                        bool(plan.get("add_remaining_traffic")),
                        fire_on_either=bool(plan.get("fire_on_either")),
                        increase_data_limit=
                        bool(plan.get("increase_data_limit")),
                        position=int(plan.get("position") or 0),
                        trigger_on=plan.get("trigger_on") or "either",
                        start_on_first_connect=
                        bool(plan.get("start_on_first_connect")),
                    ))
                    planned += 1
        if not dry_run:
            db.commit()
    counts["users_assigned_to_service"] = assigned
    counts["next_plans"] = planned
    if assigned:
        report["steps"].append(
            f"{assigned} user(s) "
            + ("would be assigned" if dry_run else "assigned")
            + " to their Rebecca service")
    return report
