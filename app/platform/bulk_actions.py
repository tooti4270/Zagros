"""Block B — the advanced bulk-actions engine (Clients spec §6).

ONE engine, two routes (seam map §2.11): ``POST /api/zagros/users/actions``
and the Services twin ``POST /api/zagros/services/{id}/users/actions``
(Block A's deferred endpoint #9), which forces the service as scope.

Semantics are Rebecca's (bulk_repository.go + validation.go, messages
verbatim), executed through Zagros' funnels so a bulk action can never
land somewhere the single-user paths cannot:

* ``delete_users`` / ``cleanup_status`` go through the §2.5 delete
  funnel (credit exactly once, revocation, tombstone);
* ``change_service`` goes through Block A's ``set_user_service``;
* status writes clear BOTH limit markers before the bridge re-sync
  (§0.3), exactly like Rebecca's ``admin_disabled_at`` /
  ``service_limit_disabled_at`` pair;
* traffic increases feed §1.5 ``created_traffic`` for member users,
  with Rebecca's created-traffic cap precheck on the owner's link.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, or_

from app.db import crud
from app.db.models import LabelGroup, User, UserTag
from app.models.user import REBECCA_USERNAME_REGEXP, UserStatus
from app.platform import services as svc
from app.utils import job_loop

ACTIONS = {
    "extend_expire", "reduce_expire", "multiply_expire", "divide_expire",
    "increase_traffic", "decrease_traffic", "multiply_traffic",
    "divide_traffic", "cleanup_status", "activate_users", "disable_users",
    "change_service", "delete_users", "set_group", "clear_group",
    "add_tags", "remove_tags",
}
LABEL_ACTIONS = {"set_group", "clear_group", "add_tags", "remove_tags"}
EXPIRE_ACTIONS = {"extend_expire", "reduce_expire", "multiply_expire",
                  "divide_expire"}
TRAFFIC_ACTIONS = {"increase_traffic", "decrease_traffic",
                   "multiply_traffic", "divide_traffic"}
MAX_BULK_DELETE = 500
CREATED_TRAFFIC_LIMIT_MESSAGE = "لیمیت حجم شما به پایان رسید"
CHANGE_SERVICE_REFUSAL = \
    "Service transfer is disabled for created-traffic and per-service traffic admins."

_DETAILS = {
    "extend_expire": "Expiration dates extended",
    "reduce_expire": "Expiration dates shortened",
    "multiply_expire": "Expiration dates multiplied",
    "divide_expire": "Expiration dates divided",
    "multiply_traffic": "Data limits multiplied for users",
    "divide_traffic": "Data limits divided for users",
    "increase_traffic": "Data limits increased for users",
    "decrease_traffic": "Data limits decreased for users",
    "cleanup_status": "Users removed by status age",
    "activate_users": "Users activated",
    "disable_users": "Users disabled",
    "change_service": "Users moved to target service",
    "delete_users": "Users deleted",
    "set_group": "Users moved to the group",
    "clear_group": "Users removed from their group",
    "add_tags": "Tags added to users",
    "remove_tags": "Tags removed from users",
}


def _bad(message: str):
    raise HTTPException(400, message)


def _normalize_tags(values) -> list[str]:
    out: list[str] = []
    for value in values or []:
        tag = str(value).strip()
        if tag and tag not in out:
            out.append(tag)
    return out


def validate_payload(payload: dict) -> dict:
    """Rebecca's ValidateBulkUsersAction, message for message. Mutates
    and returns the normalized payload."""
    if not isinstance(payload, dict):
        _bad("payload is required")
    action = payload.get("action")
    if action not in ACTIONS:
        _bad("unsupported bulk action")
    for gid in payload.get("group_ids") or []:
        if not isinstance(gid, int) or (gid <= 0 and gid != -1):
            _bad("group_ids must be positive integers")
    tags = _normalize_tags(payload.get("tags"))
    if payload.get("tags") and not tags:
        _bad("tags must not be blank")
    payload["tags"] = tags
    tag_match = payload.get("tag_match") or "any"
    if tag_match not in ("any", "all"):
        _bad("tag_match must be any or all")
    payload["tag_match"] = tag_match
    if action == "set_group":
        target = payload.get("target_group_id")
        if target is None or int(target) <= 0:
            _bad("target_group_id is required")
    if action in ("add_tags", "remove_tags"):
        target_tags = _normalize_tags(payload.get("target_tags"))
        if not target_tags:
            _bad("target_tags is required")
        payload["target_tags"] = target_tags
    if action in ("extend_expire", "reduce_expire", "cleanup_status"):
        days = payload.get("days")
        if days is None or int(days) <= 0:
            _bad("days must be a positive integer")
    if action in ("multiply_expire", "divide_expire", "multiply_traffic",
                  "divide_traffic"):
        factor = payload.get("factor")
        if factor is None or float(factor) <= 0:
            _bad("factor must be a positive number")
    if action in ("increase_traffic", "decrease_traffic"):
        gb = payload.get("gigabytes")
        if gb is None or float(gb) <= 0:
            _bad("gigabytes must be a positive number")
    if action == "cleanup_status":
        statuses = payload.get("statuses") or ["expired", "limited"]
        for status in statuses:
            if status not in ("expired", "limited"):
                _bad("cleanup_status only accepts expired or limited")
        payload["statuses"] = statuses
    scope = payload.get("scope") or []
    if scope:
        cleaned = []
        for status in scope:
            if status == "deleted":
                continue
            if status not in cleaned:
                cleaned.append(status)
        if not cleaned:
            _bad("scope cannot be empty or include deleted")
        payload["scope"] = cleaned
    if payload.get("service_id") is not None \
            and int(payload["service_id"]) <= 0:
        _bad("service_id must be a positive integer")
    if action == "change_service":
        target = payload.get("target_service_id")
        if target is None:
            _bad("target_service_id is required. Users must be assigned "
                 "to a service.")
        if int(target) <= 0:
            _bad("target_service_id must be a positive integer when "
                 "provided for change_service")
    if payload.get("service_id_is_null") and payload.get("service_id"):
        _bad("service_id and service_id_is_null cannot both be set")
    usernames = payload.get("usernames") or []
    if len(usernames) > 500:
        _bad("at most 500 usernames can be targeted per bulk action")
    if usernames:
        seen: dict[str, str] = {}
        for value in usernames:
            username = str(value).strip()
            if not (3 <= len(username) <= 32) \
                    or not REBECCA_USERNAME_REGEXP.match(username):
                _bad("Username only can be 3 to 32 characters and contain "
                     "a-z, 0-9, underscores, hyphens, dots, or @.")
            seen.setdefault(username.lower(), username)
        payload["usernames"] = list(seen.values())
    for field in ("last_online_days", "status_age_days",
                  "created_before_days"):
        value = payload.get(field)
        if value is not None and int(value) <= 0:
            _bad(f"{field} must be a positive integer")
    if payload.get("status_age_days") is not None and not payload.get("scope"):
        _bad("status_age_days requires at least one status in scope")
    # Safety batch: dry_run (preview) is supported for EVERY action —
    # the operator always sees the exact target list before applying.
    if action == "delete_users":
        has_target = bool(payload.get("usernames")) \
            or payload.get("last_online_days") is not None \
            or payload.get("status_age_days") is not None \
            or payload.get("created_before_days") is not None
        if not has_target:
            _bad("delete_users requires usernames or at least one "
                 "time-based condition")
    return payload


def _status_scope(scope, defaults):
    values = list(scope) if scope else list(defaults or [])
    out = []
    for status in values:
        if status and status != "deleted" and status not in out:
            out.append(status)
    return out


def _resolve_target_admin(db, caller, caller_row, payload):
    """Rebecca's targetAdmin: a non-global requester targets only their
    own users; a global one may name an admin (or target everyone)."""
    named = (payload.get("admin_username") or "").strip()
    if not caller.is_sudo:
        if named and named.lower() != caller.username.lower():
            raise HTTPException(
                403, "Standard admins can only target their own users")
        return caller_row
    if named:
        row = crud.get_admin(db, named)
        if row is None:
            raise HTTPException(404, "Admin not found")
        return row
    return None


def _check_service_scope(runtime, caller, target_admin, service_id,
                         *, target: bool = False):
    if service_id is None:
        return
    if runtime is None:
        # Fail closed: without the platform runtime assignment cannot
        # be verified, so a non-sudo caller may not scope/move to a
        # service (sudo unaffected).
        if not caller.is_sudo:
            raise HTTPException(
                403, "Target service not assigned to admin" if target
                else "Service not assigned to admin")
        return
    service = svc.get_service(runtime.session_factory, service_id)
    if service is None:
        raise HTTPException(
            404, "Target service not found" if target else "Service not found")
    if caller.is_sudo:
        return
    assigned = svc.admin_service_ids(runtime.session_factory,
                                     target_admin.id if target_admin else None)
    if service_id not in (assigned or []):
        raise HTTPException(
            403, "Target service not assigned to admin" if target
            else "Service not assigned to admin")


def _base_query(db, payload, target_admin):
    """bulkFilter: never deleted; admin scope; service scope; label
    filter; usernames; the three time-based conditions."""
    query = db.query(User).filter(User.status != UserStatus.deleted)
    if target_admin is not None:
        query = query.filter(User.admin_id == target_admin.id)
    if payload.get("service_id"):
        query = query.filter(User.service_id == int(payload["service_id"]))
    elif payload.get("service_id_is_null"):
        query = query.filter(User.service_id.is_(None))
    group_ids = payload.get("group_ids") or []
    if group_ids:
        clauses = []
        if -1 in group_ids:
            clauses.append(User.group_id.is_(None))
        real = [g for g in group_ids if g != -1]
        if real:
            clauses.append(User.group_id.in_(real))
        query = query.filter(or_(*clauses))
    tags = payload.get("tags") or []
    if tags:
        if payload.get("tag_match") == "all":
            for tag in tags:
                query = query.filter(User.id.in_(
                    db.query(UserTag.user_id).filter(UserTag.tag == tag)))
        else:
            query = query.filter(User.id.in_(
                db.query(UserTag.user_id).filter(UserTag.tag.in_(tags))))
    usernames = payload.get("usernames") or []
    if usernames:
        query = query.filter(
            func.lower(User.username).in_([u.lower() for u in usernames]))
    now = datetime.utcnow()
    if payload.get("last_online_days") is not None:
        cutoff = now - timedelta(days=int(payload["last_online_days"]))
        query = query.filter(User.online_at.isnot(None),
                             User.online_at <= cutoff)
    if payload.get("status_age_days") is not None:
        scope = _status_scope(payload.get("scope"), None)
        if scope:
            query = query.filter(User.status.in_(scope))
        cutoff = now - timedelta(days=int(payload["status_age_days"]))
        query = query.filter(User.last_status_change.isnot(None),
                             User.last_status_change <= cutoff)
    if payload.get("created_before_days") is not None:
        cutoff = now - timedelta(days=int(payload["created_before_days"]))
        query = query.filter(User.created_at <= cutoff)
    return query


def _bridge(db, user, runtime) -> None:
    if runtime is None:
        return
    from app.platform import provisioning

    job_loop.run(provisioning.sync_user(runtime, user, None))


def _traffic_status(user, new_limit: int) -> str:
    """Rebecca's adjustBulkLimit status CASE."""
    current = user.status.value
    if current in ("disabled", "on_hold", "expired"):
        return current
    if new_limit > 0 and (user.used_traffic or 0) >= new_limit:
        return "limited"
    return "active"


def _expire_status(user, new_expire, now_ts: float) -> str:
    """Rebecca's adjustBulkExpire status CASE."""
    current = user.status.value
    if current in ("disabled", "limited"):
        return current
    if new_expire is not None and new_expire <= now_ts:
        return "expired"
    if current == "expired":
        return "active"
    return current


def _created_increments(users, amount_of) -> dict:
    """(admin_id, service_id) -> total created-traffic increment for
    member users (§1.5 lives on the link; non-members accrue nowhere)."""
    increments: dict[tuple[int, int], int] = {}
    for user in users:
        amount = amount_of(user)
        if amount and user.service_id is not None \
                and user.admin_id is not None:
            key = (user.admin_id, user.service_id)
            increments[key] = increments.get(key, 0) + amount
    return increments


def _check_created_limits(runtime, increments) -> None:
    if runtime is None:
        return
    sf = runtime.session_factory
    for (admin_id, service_id), amount in increments.items():
        if amount <= 0:
            continue
        link = svc.get_link(sf, admin_id, service_id)
        if link is None:
            continue
        if link.get("traffic_limit_mode") == "created_traffic" \
                and link.get("data_limit") \
                and (link.get("created_traffic") or 0) + amount \
                > link["data_limit"]:
            raise HTTPException(403, CREATED_TRAFFIC_LIMIT_MESSAGE)


def _accrue_created(runtime, increments) -> None:
    if runtime is None:
        return
    for (admin_id, service_id), amount in increments.items():
        if amount:
            svc.accrue_created_traffic(runtime.session_factory, admin_id,
                                        service_id, amount)


def _check_activate_capacity(db, payload, targets, target_admin) -> None:
    """Rebecca's ensureBulkActivateCapacityTx, Zagros-shaped: per
    (owner, service) group — users_limit (admin max_users or the link's)
    plus the traffic-reached refusals."""
    if not targets:
        return
    runtime = svc.platform_runtime()
    groups: dict[tuple, list] = {}
    for user in targets:
        groups.setdefault((user.admin_id, user.service_id), []).append(user)
    for (admin_id, service_id), members in groups.items():
        if admin_id is None:
            continue
        from app.db.models import Admin as LegacyAdmin

        admin_row = db.query(LegacyAdmin).get(admin_id)
        if admin_row is None:
            continue
        required = len(members)
        use_service_limits = bool(getattr(admin_row, "use_service_limits",
                                          False))
        if use_service_limits and service_id is not None and runtime:
            link = svc.get_link(runtime.session_factory, admin_id, service_id)
            if link is None:
                raise HTTPException(403, "Service not assigned to admin")
            if link.get("traffic_limit_mode") == "used_traffic" \
                    and link.get("data_limit") \
                    and (link.get("used_traffic") or 0) >= link["data_limit"]:
                raise HTTPException(
                    403, "This service traffic limit has been reached. "
                         "You can't activate users in this service.")
            limit = link.get("users_limit")
            if limit:
                active = db.query(User).filter(
                    User.admin_id == admin_id,
                    User.service_id == service_id,
                    User.status == UserStatus.active).count()
                if active + required > limit:
                    _bad(f"Users limit reached. Maximum active users: {limit}")
            continue
        consume_cap = getattr(admin_row, "traffic_consume_limit", None)
        if consume_cap:
            used_total = db.query(func.coalesce(func.sum(User.used_traffic), 0)) \
                .filter(User.admin_id == admin_id).scalar()
            if used_total >= consume_cap:
                raise HTTPException(
                    403, "Admin traffic limit reached. You can't activate "
                         "users for this admin.")
        limit = getattr(admin_row, "max_users", None)
        if limit:
            active = db.query(User).filter(
                User.admin_id == admin_id,
                User.status == UserStatus.active).count()
            if active + required > limit:
                _bad(f"Users limit reached. Maximum active users: {limit}")


_TARGET_FIELDS = ("usernames", "admin_username", "service_id",
                  "service_id_is_null", "group_ids", "tags", "scope",
                  "last_online_days", "status_age_days",
                  "created_before_days")


def has_explicit_target(payload: dict) -> bool:
    """True when the operator actually narrowed WHO the action hits.

    An empty target used to silently mean "all users" — the single most
    dangerous bulk footgun. Action parameters (days/factor/statuses for
    cleanup) do NOT count as targeting."""
    return any(payload.get(field) for field in _TARGET_FIELDS)


def _preview(action: str, users: list, *, all_users: bool) -> dict:
    listed = users[:500]
    return {
        "detail": "Users matching the selected conditions",
        "action": action,
        "dry_run": True,
        "count": len(users),
        "user_ids": [u.id for u in listed],
        "usernames": [u.username for u in listed],
        "targets": [{"id": u.id, "username": u.username,
                     "status": u.status.value,
                     "service_id": u.service_id} for u in listed],
        "truncated": len(users) > len(listed),
        "all_users": all_users,
        "requires_confirm_all": all_users,
    }


def run_bulk_action(db, caller, payload: dict, *,
                    forced_service_id: int | None = None) -> dict:
    """Execute one bulk action. ``caller`` is the platform admin
    (contextvar shape: .username / .is_sudo). Returns {detail, count,
    user_ids}."""
    payload = validate_payload(dict(payload or {}))
    action = payload["action"]
    if forced_service_id is not None:
        payload["service_id"] = forced_service_id
        payload["service_id_is_null"] = None
    runtime = svc.platform_runtime()
    caller_row = crud.get_admin(db, caller.username)
    if caller_row is None:
        raise HTTPException(403, "You're not allowed")
    target_admin = _resolve_target_admin(db, caller, caller_row, payload)
    _check_service_scope(runtime, caller, target_admin,
                          payload.get("service_id"))
    if action == "change_service":
        _check_service_scope(runtime, caller, target_admin,
                             payload.get("target_service_id"), target=True)
        # the refusal: created-traffic / per-service-limit admins may
        # not move users between services (verbatim)
        admin_for_check = target_admin or caller_row
        if getattr(admin_for_check, "use_service_limits", False):
            raise HTTPException(403, CHANGE_SERVICE_REFUSAL)
        if runtime is not None and target_admin is not None:
            links = [svc.get_link(runtime.session_factory, target_admin.id,
                                  sid)
                     for sid in svc.admin_service_ids(
                         runtime.session_factory, target_admin.id)]
            if any(link and link.get("traffic_limit_mode")
                   == "created_traffic" for link in links):
                raise HTTPException(403, CHANGE_SERVICE_REFUSAL)

    query = _base_query(db, payload, target_admin)
    now = datetime.utcnow()
    now_ts = now.timestamp()

    # ---- resolve the affected set per action ------------------------ #
    if action in EXPIRE_ACTIONS:
        scope = _status_scope(payload.get("scope"), ["active"])
        users = [u for u in query.all() if u.status.value in scope]
    elif action in TRAFFIC_ACTIONS:
        scope = _status_scope(payload.get("scope"), ["active"])
        users = [u for u in query.all()
                 if u.status.value in scope
                 and u.data_limit is not None and u.data_limit > 0]
    elif action == "cleanup_status":
        cutoff = now - timedelta(days=int(payload["days"]))
        users = [u for u in query.all()
                 if u.status.value in payload["statuses"]
                 and u.last_status_change is not None
                 and u.last_status_change <= cutoff]
    elif action == "activate_users":
        users = [u for u in query.all() if u.status.value != "active"]
    elif action == "disable_users":
        users = [u for u in query.all() if u.status.value != "disabled"]
    elif action == "change_service":
        target_service = int(payload["target_service_id"])
        users = [u for u in query.all() if u.service_id != target_service]
    elif action == "delete_users":
        scope = _status_scope(payload.get("scope"), None)
        users = query.all()
        if scope:
            users = [u for u in users if u.status.value in scope]
    else:  # label actions: the base filter is the whole targeting
        users = query.all()

    # ---- delete_users: dry run + the 500 cap + cap-gate precheck ---- #
    if action == "delete_users":
        if not payload.get("dry_run") and len(users) > MAX_BULK_DELETE:
            _bad(f"The selected conditions match more than "
                 f"{MAX_BULK_DELETE} users. Narrow the conditions and "
                 f"try again.")
        # precheck every cap gate before touching anyone (Rebecca
        # checks delete permission for the whole batch up front)
        projected: dict[tuple[int, int], int] = {}
        for user in users:
            if user.service_id is None or user.admin_id is None \
                    or runtime is None:
                continue
            link = svc.get_link(runtime.session_factory, user.admin_id,
                                user.service_id)
            if link and link.get("delete_user_usage_limit_enabled") \
                    and link.get("delete_user_usage_limit") is not None:
                key = (user.admin_id, user.service_id)
                projected[key] = projected.get(key, 0) \
                    + int(user.lifetime_used_traffic or 0)
                if (link.get("deleted_users_usage") or 0) + projected[key] \
                        > link["delete_user_usage_limit"]:
                    raise HTTPException(
                        403, "Deleting this user would exceed the "
                             "deleted-user usage limit for the service.")

    if action == "activate_users":
        _check_activate_capacity(db, payload, users, target_admin)

    # ---- created-traffic precheck for increases --------------------- #
    increments: dict[tuple[int, int], int] = {}
    if action == "increase_traffic":
        delta = max(int(round(float(payload["gigabytes"]) * 1024 ** 3)), 1)
        increments = _created_increments(users, lambda u: delta)
        _check_created_limits(runtime, increments)
    elif action == "multiply_traffic":
        factor = float(payload["factor"])
        increments = _created_increments(
            users, lambda u: max(int(round(u.data_limit * factor))
                                 - u.data_limit, 0))
        _check_created_limits(runtime, increments)

    # ---- safety gate: preview for every action; empty target needs an
    # explicit "all users" confirmation before anything is applied ---- #
    all_users = not has_explicit_target(payload)
    if payload.get("dry_run"):
        return _preview(action, users, all_users=all_users)
    if all_users and not payload.get("confirm_all"):
        raise HTTPException(400, {
            "code": "bulk_confirm_all_required",
            "message": "هیچ هدفی انتخاب نشده است؛ این عملیات روی همهٔ "
                       "کاربران اجرا می‌شود. برای ادامه باید تأیید "
                       "«همهٔ کاربران» را صریحاً بدهید (confirm_all).",
            "count": len(users),
            "usernames": [u.username for u in users[:500]],
        })

    # ---- apply ------------------------------------------------------- #
    affected_ids: list[int] = []
    count = 0
    if action in ("delete_users", "cleanup_status"):
        for user in users:
            if crud.delete_user_funnel(db, user, runtime=runtime):
                count += 1
                affected_ids.append(user.id)
    elif action == "change_service":
        target_service = int(payload["target_service_id"])
        failures = 0
        for user in users:
            try:
                crud.set_user_service(db, user, target_service,
                                      runtime=runtime)
                count += 1
                affected_ids.append(user.id)
            except (crud.AdminLimitError, crud.ServiceAssignmentError):
                failures += 1
        if users and failures == len(users):
            raise HTTPException(
                403, "Service transfer failed for every targeted user.")
    elif action in ("activate_users", "disable_users"):
        new_status = UserStatus.active if action == "activate_users" \
            else UserStatus.disabled
        for user in users:
            user.status = new_status
            user.last_status_change = now
            # bulk status changes clear BOTH markers (§2.11)
            user.admin_limit_disabled = False
            user.service_limit_disabled_at = None
            db.add(user)
            db.commit()
            _bridge(db, user, runtime)
            count += 1
            affected_ids.append(user.id)
    elif action in EXPIRE_ACTIONS:
        delta_days = payload.get("days")
        factor = payload.get("factor")
        for user in users:
            if user.status.value == "on_hold":
                duration = user.on_hold_expire_duration
                if duration is None:
                    continue
                if delta_days is not None:
                    delta = int(delta_days) * 86400
                    if action == "reduce_expire":
                        delta = -delta
                    user.on_hold_expire_duration = max(duration + delta, 0)
                else:
                    f = float(factor) if action == "multiply_expire" \
                        else 1.0 / float(factor)
                    user.on_hold_expire_duration = max(
                        int(round(duration * f)), 0)
                db.add(user)
                db.commit()
                count += 1
                affected_ids.append(user.id)
                continue
            if user.expire is None:
                continue
            if delta_days is not None:
                delta = int(delta_days) * 86400
                if action == "reduce_expire":
                    delta = -delta
                new_expire = user.expire + delta
            else:
                f = float(factor) if action == "multiply_expire" \
                    else 1.0 / float(factor)
                if user.expire <= now_ts:
                    continue
                new_expire = int(round(now_ts + (user.expire - now_ts) * f))
            new_status = _expire_status(user, new_expire, now_ts)
            user.expire = new_expire
            if new_status != user.status.value:
                user.status = UserStatus(new_status)
                user.last_status_change = now
            db.add(user)
            db.commit()
            _bridge(db, user, runtime)
            count += 1
            affected_ids.append(user.id)
    elif action in TRAFFIC_ACTIONS:
        for user in users:
            if action in ("increase_traffic", "decrease_traffic"):
                delta = max(int(round(float(payload["gigabytes"])
                                      * 1024 ** 3)), 1)
                if action == "decrease_traffic":
                    delta = -delta
                new_limit = max((user.data_limit or 0) + delta, 0)
            else:
                f = float(payload["factor"]) \
                    if action == "multiply_traffic" \
                    else 1.0 / float(payload["factor"])
                new_limit = int(round((user.data_limit or 0) * f))
            new_status = _traffic_status(user, new_limit)
            user.data_limit = new_limit
            if new_status != user.status.value:
                user.status = UserStatus(new_status)
                user.last_status_change = now
            db.add(user)
            db.commit()
            _bridge(db, user, runtime)
            count += 1
            affected_ids.append(user.id)
        _accrue_created(runtime, increments)
    elif action == "set_group":
        group_id = int(payload["target_group_id"])
        if db.query(LabelGroup).get(group_id) is None:
            raise HTTPException(404, "Group not found")
        for user in users:
            user.group_id = group_id
            db.add(user)
            count += 1
            affected_ids.append(user.id)
        db.commit()
    elif action == "clear_group":
        for user in users:
            user.group_id = None
            db.add(user)
            count += 1
            affected_ids.append(user.id)
        db.commit()
    elif action in ("add_tags", "remove_tags"):
        target_tags = payload["target_tags"]
        for user in users:
            current = list(user.tags or [])
            if action == "add_tags":
                merged = current + [t for t in target_tags
                                    if t not in current]
                crud._replace_user_tags(db, user, merged)
            else:
                crud._replace_user_tags(
                    db, user, [t for t in current if t not in target_tags])
            count += 1
            affected_ids.append(user.id)
        db.commit()

    return {"detail": _DETAILS[action], "count": count,
            "user_ids": affected_ids}
