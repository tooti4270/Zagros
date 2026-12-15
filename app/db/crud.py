"""
Functions for managing proxy hosts, users, user templates, nodes, and administrative tasks.
"""

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, List, Optional, Tuple, Union

from sqlalchemy import and_, delete, func, or_
from sqlalchemy.orm import Query, Session, joinedload
from sqlalchemy.sql.functions import coalesce

from app.db.models import (
    JWT,
    TLS,
    Admin,
    AdminUsageLogs,
    NextPlan,
    Node,
    NodeUserUsage,
    NotificationReminder,
    Proxy,
    ProxyHost,
    ProxyInbound,
    ProxyTypes,
    System,
    User,
    UserTemplate,
    UserUsageResetLogs,
)
from app.models.admin import AdminCreate, AdminModify, AdminPartialModify
from app.models.proxy import ProxyHost as ProxyHostModify
from app.models.user import (
    ReminderType,
    UserCreate,
    UserDataLimitResetStrategy,
    UserModify,
    UserResponse,
    UserStatus,
    UserUsageResponse,
)
from app.models.user_template import UserTemplateCreate, UserTemplateModify
from app.utils.helpers import calculate_expiration_days, calculate_usage_percent
from app.utils.online import ONLINE_WINDOW_SECONDS
from config import NOTIFY_DAYS_LEFT, NOTIFY_REACHED_USAGE_PERCENT, USERS_AUTODELETE_DAYS


def add_default_host(db: Session, inbound: ProxyInbound):
    """
    Adds a default host to a proxy inbound.

    Args:
        db (Session): Database session.
        inbound (ProxyInbound): Proxy inbound to add the default host to.
    """
    host = ProxyHost(remark="🛸 Zagros ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]", address="{SERVER_IP}", inbound=inbound)
    db.add(host)
    db.commit()


def get_or_create_inbound(db: Session, inbound_tag: str) -> ProxyInbound:
    """
    Retrieves or creates a proxy inbound based on the given tag.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.

    Returns:
        ProxyInbound: The retrieved or newly created proxy inbound.
    """
    inbound = db.query(ProxyInbound).filter(ProxyInbound.tag == inbound_tag).first()
    if not inbound:
        inbound = ProxyInbound(tag=inbound_tag)
        db.add(inbound)
        db.commit()
        add_default_host(db, inbound)
        db.refresh(inbound)
    return inbound


def remove_inbound_row(db: Session, inbound_tag: str) -> bool:
    """Delete a legacy ``inbounds`` row plus every association pointing at it.

    ``exclude_inbounds_association`` and ``template_inbounds_association``
    are plain ``REFERENCES inbounds(tag)`` FKs with no ON DELETE CASCADE, so
    deleting a wizard-removed listener while a restored proxy (or a user
    template) still references its tag makes MySQL answer 1451 and the DELETE
    endpoint 500. The association rows are removed first, then the inbound
    (its hosts go with it via delete-orphan). Returns True when a row was
    actually deleted.

    SQLite note: the test harness enables ``PRAGMA foreign_keys`` so the
    same ordering is pinned there.
    """
    from app.db.models import (
        excluded_inbounds_association,
        template_inbounds_association,
    )

    db.execute(excluded_inbounds_association.delete().where(
        excluded_inbounds_association.c.inbound_tag == inbound_tag))
    db.execute(template_inbounds_association.delete().where(
        template_inbounds_association.c.inbound_tag == inbound_tag))
    row = db.query(ProxyInbound).filter(ProxyInbound.tag == inbound_tag).first()
    if row is None:
        # still commit the association cleanup (a stray tag could point at a
        # non-existent inbound row only when broken data was pre-existing)
        db.commit()
        return False
    db.delete(row)
    db.commit()
    return True


def get_hosts(db: Session, inbound_tag: str) -> List[ProxyHost]:
    """
    Retrieves hosts for a given inbound tag.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.

    Returns:
        List[ProxyHost]: List of hosts for the inbound.
    """
    inbound = get_or_create_inbound(db, inbound_tag)
    return inbound.hosts


def add_host(db: Session, inbound_tag: str, host: ProxyHostModify) -> List[ProxyHost]:
    """
    Adds a new host to a proxy inbound.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.
        host (ProxyHostModify): Host details to be added.

    Returns:
        List[ProxyHost]: Updated list of hosts for the inbound.
    """
    inbound = get_or_create_inbound(db, inbound_tag)
    inbound.hosts.append(
        ProxyHost(
            remark=host.remark,
            address=host.address,
            port=host.port,
            path=host.path,
            sni=host.sni,
            host=host.host,
            inbound=inbound,
            security=host.security,
            alpn=host.alpn,
            fingerprint=host.fingerprint
        )
    )
    db.commit()
    db.refresh(inbound)
    return inbound.hosts


def update_hosts(db: Session, inbound_tag: str, modified_hosts: List[ProxyHostModify]) -> List[ProxyHost]:
    """
    Updates hosts for a given inbound tag.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.
        modified_hosts (List[ProxyHostModify]): List of modified hosts.

    Returns:
        List[ProxyHost]: Updated list of hosts for the inbound.
    """
    inbound = get_or_create_inbound(db, inbound_tag)
    inbound.hosts = [
        ProxyHost(
            remark=host.remark,
            address=host.address,
            port=host.port,
            path=host.path,
            sni=host.sni,
            host=host.host,
            inbound=inbound,
            security=host.security,
            alpn=host.alpn,
            fingerprint=host.fingerprint,
            allowinsecure=host.allowinsecure,
            is_disabled=host.is_disabled,
            mux_enable=host.mux_enable,
            fragment_setting=host.fragment_setting,
            noise_setting=host.noise_setting,
            random_user_agent=host.random_user_agent,
            use_sni_as_host=host.use_sni_as_host,
            address_selection_mode=getattr(host, "address_selection_mode", None) or "random",
            address_selection_ttl=getattr(host, "address_selection_ttl", None),
            sni_selection_mode=getattr(host, "sni_selection_mode", None) or "random",
            sni_selection_ttl=getattr(host, "sni_selection_ttl", None),
            host_selection_mode=getattr(host, "host_selection_mode", None) or "random",
            host_selection_ttl=getattr(host, "host_selection_ttl", None),
        ) for host in modified_hosts
    ]
    db.commit()
    db.refresh(inbound)
    return inbound.hosts


def get_user_queryset(db: Session) -> Query:
    """
    Retrieves the base user query with joined admin details.

    Args:
        db (Session): Database session.

    Returns:
        Query: Base user query.
    """
    return db.query(User).options(joinedload(User.admin)).options(joinedload(User.next_plans))


def get_user(db: Session, username: str) -> Optional[User]:
    """
    Retrieves a user by username.

    Args:
        db (Session): Database session.
        username (str): The username of the user.

    Returns:
        Optional[User]: The user object if found, else None.
    """
    return get_user_queryset(db).filter(User.username == username).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    """
    Retrieves a user by user ID.

    Args:
        db (Session): Database session.
        user_id (int): The ID of the user.

    Returns:
        Optional[User]: The user object if found, else None.
    """
    return get_user_queryset(db).filter(User.id == user_id).first()


UsersSortingOptions = Enum('UsersSortingOptions', {
    'username': User.username.asc(),
    'used_traffic': User.used_traffic.asc(),
    'data_limit': User.data_limit.asc(),
    'expire': User.expire.asc(),
    'created_at': User.created_at.asc(),
    '-username': User.username.desc(),
    '-used_traffic': User.used_traffic.desc(),
    '-data_limit': User.data_limit.desc(),
    '-expire': User.expire.desc(),
    '-created_at': User.created_at.desc(),
})


def get_users(db: Session,
              offset: Optional[int] = None,
              limit: Optional[int] = None,
              usernames: Optional[List[str]] = None,
              search: Optional[str] = None,
              status: Optional[Union[UserStatus, list]] = None,
              sort: Optional[List[UsersSortingOptions]] = None,
              admin: Optional[Admin] = None,
              admins: Optional[List[str]] = None,
              template_id: Optional[int] = None,
              reset_strategy: Optional[Union[UserDataLimitResetStrategy, list]] = None,
              return_with_count: bool = False,
              include_deleted: bool = False) -> Union[List[User], Tuple[List[User], int]]:
    """
    Retrieves users based on various filters and options.

    Args:
        db (Session): Database session.
        offset (Optional[int]): Number of records to skip.
        limit (Optional[int]): Number of records to retrieve.
        usernames (Optional[List[str]]): List of usernames to filter by.
        search (Optional[str]): Search term to filter by username or note.
        status (Optional[Union[UserStatus, list]]): User status or list of statuses to filter by.
        sort (Optional[List[UsersSortingOptions]]): Sorting options.
        admin (Optional[Admin]): Admin to filter users by.
        admins (Optional[List[str]]): List of admin usernames to filter users by.
        reset_strategy (Optional[Union[UserDataLimitResetStrategy, list]]): Data limit reset strategy to filter by.
        return_with_count (bool): Whether to return the total count of users.

    Returns:
        Union[List[User], Tuple[List[User], int]]: List of users or tuple of users and total count.
    """
    query = get_user_queryset(db)

    if search:
        query = query.filter(or_(User.username.ilike(f"%{search}%"), User.note.ilike(f"%{search}%")))

    if usernames:
        query = query.filter(User.username.in_(usernames))

    if status:
        if isinstance(status, list):
            query = query.filter(User.status.in_(status))
        else:
            query = query.filter(User.status == status)
    elif not include_deleted:
        # Soft-deleted users (§2.5) are invisible to ordinary listings;
        # only an explicit status=deleted query (or include_deleted for
        # accounting readers) surfaces them.
        query = query.filter(User.status != UserStatus.deleted)

    if reset_strategy:
        if isinstance(reset_strategy, list):
            query = query.filter(User.data_limit_reset_strategy.in_(reset_strategy))
        else:
            query = query.filter(User.data_limit_reset_strategy == reset_strategy)

    if admin:
        query = query.filter(User.admin == admin)

    if admins:
        query = query.filter(User.admin.has(Admin.username.in_(admins)))
    # f-templink-1: template membership filter (Users page column/filter).
    if template_id:
        query = query.filter(User.template_id == int(template_id))

    if return_with_count:
        count = query.count()

    # f-usersort-1: deterministic ordering. Without a default ORDER BY,
    # PostgreSQL returns heap order — rows jump between pages after any
    # UPDATE, so pagination repeats/loses users. An explicit sort still gets
    # a unique tie-breaker (id) so pages are stable when sort keys tie.
    if sort:
        query = query.order_by(*(opt.value for opt in sort), User.id)
    else:
        query = query.order_by(User.id)

    if offset:
        query = query.offset(offset)
    if limit:
        query = query.limit(limit)

    if return_with_count:
        return query.all(), count

    return query.all()


def get_user_usages(db: Session, dbuser: User, start: datetime, end: datetime) -> List[UserUsageResponse]:
    """
    Retrieves user usages within a specified date range.

    Args:
        db (Session): Database session.
        dbuser (User): The user object.
        start (datetime): Start date for usage retrieval.
        end (datetime): End date for usage retrieval.

    Returns:
        List[UserUsageResponse]: List of user usage responses.
    """

    usages = {0: UserUsageResponse(  # Main Core
        node_id=None,
        node_name="Master",
        used_traffic=0
    )}

    for node in db.query(Node).all():
        usages[node.id] = UserUsageResponse(
            node_id=node.id,
            node_name=node.name,
            used_traffic=0
        )

    cond = and_(NodeUserUsage.user_id == dbuser.id,
                NodeUserUsage.created_at >= start,
                NodeUserUsage.created_at <= end)

    for v in db.query(NodeUserUsage).filter(cond):
        try:
            usages[v.node_id or 0].used_traffic += v.used_traffic
        except KeyError:
            pass

    return list(usages.values())


def get_users_count(db: Session, status: UserStatus = None, admin: Admin = None) -> int:
    """
    Retrieves the count of users based on status and admin filters.

    Args:
        db (Session): Database session.
        status (UserStatus, optional): Status to filter users by.
        admin (Admin, optional): Admin to filter users by.

    Returns:
        int: Count of users matching the criteria.
    """
    query = db.query(User.id)
    if admin:
        query = query.filter(User.admin == admin)
    if status:
        query = query.filter(User.status == status)
    else:
        # "Total users" never counts soft-deleted rows (§2.5).
        query = query.filter(User.status != UserStatus.deleted)
    return query.count()


# --------------------------------------------------------------------- #
# Admin governance (Zagros)
#
# Four optional caps on every DB-backed admin account, all enforced
# transaction-safely (the admin row is locked with SELECT ... FOR UPDATE
# before any check runs, so concurrent writers serialize on the row; on
# SQLite the database-level write lock provides the same guarantee):
#
#   * max_users             — create_user fails once the admin owns that
#                             many users.
#   * expire_at             — login and every admin API action die.
#   * traffic_alloc_limit   — create_user/update_user fail when the sum
#                             of users' data_limit would exceed the
#                             admin's allocation budget.
#   * traffic_consume_limit — when the sum of users' LIFETIME traffic
#                             (used_traffic + reset logs) reaches the cap,
#                             all of the admin's users are SUSPENDED
#                             (status=disabled, flagged, never deleted);
#                             raising the cap (or removing it) re-activates
#                             exactly the users the reconciler suspended.
# --------------------------------------------------------------------- #

class AdminLimitError(Exception):
    """A create/update was rejected by an admin-governance cap."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def admin_is_expired(dbadmin: Admin) -> bool:
    return dbadmin.expire_at is not None and dbadmin.expire_at <= datetime.utcnow()


def admin_lifetime_usage(db: Session, admin_id: int) -> int:
    """Total bytes ever consumed by this admin's users (survives resets)."""
    live = db.query(func.coalesce(func.sum(User.used_traffic), 0)) \
        .filter(User.admin_id == admin_id).scalar()
    past = db.query(func.coalesce(func.sum(UserUsageResetLogs.used_traffic_at_reset), 0)) \
        .join(User, User.id == UserUsageResetLogs.user_id) \
        .filter(User.admin_id == admin_id).scalar()
    return int(live or 0) + int(past or 0)


def admin_allocated_traffic(db: Session, admin_id: int) -> int:
    """Sum of users' data_limit (the admin's allocated budget in use)."""
    total = db.query(func.coalesce(func.sum(User.data_limit), 0)) \
        .filter(User.admin_id == admin_id).scalar()
    return int(total or 0)


def _lock_admin_row(db: Session, admin_id: int) -> None:
    """Serialize concurrent governance decisions on the admin row until the
    session commits.

    * Postgres/MySQL: ``SELECT ... FOR UPDATE`` — the loser of a race
      blocks until the winner commits, then reads the fresh committed
      counters. Race-free by construction.
    * SQLite has no row locks or FOR UPDATE; a REAL UPDATE statement
      (same-value assignment still writes) takes the database write lock
      for the rest of the transaction, which serializes writers exactly
      the same way.
    """
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        db.execute(
            Admin.__table__.update()
            .where(Admin.id == admin_id)
            .values(users_usage=Admin.users_usage)
        )
    else:
        db.query(Admin.id).filter(Admin.id == admin_id).with_for_update().first()


def _dump_template_ids(ids) -> Optional[str]:
    """f-reseller-policy-1: JSON-encode the enforced-template id list.

    None/empty -> NULL (unrestricted); the dashboard sends [1, 2] lists."""
    if not ids:
        return None
    import json as _json
    try:
        clean = sorted({int(i) for i in ids})
    except (TypeError, ValueError):
        return None
    return _json.dumps(clean) if clean else None


def _load_template_ids(raw) -> List[int]:
    import json as _json
    if not raw:
        return []
    try:
        val = _json.loads(raw)
    except (ValueError, TypeError):
        return []
    return [int(i) for i in val] if isinstance(val, (list, tuple)) else []


def _enforce_reseller_user_policy(db: Session, admin: Optional[Admin],
                                  user: "UserCreate") -> None:
    """f-reseller-policy-1 — creation-side policy for resellers (FR).

    Mutates ``user`` so the stored user ALWAYS matches the admin's policy:
      * enforced templates: the user must come from one of the admin's
        templates; quota, expiry and access are re-applied from the template
        row server-side, whatever the API request claimed;
      * max_user_duration_days: expiry (or on-hold duration) beyond the cap
        is REJECTED with a clear governance error;
      * clamp_user_expiry: instead of rejecting, expiry is pulled back to
        the admin's own expire_at.

    Runs BEFORE _check_user_create_limits so the budget sees the FINAL
    (template-locked) data_limit, never the client-sent one.
    """
    if admin is None:
        return

    # -- expiry guards ------------------------------------------------
    max_days = admin.max_user_duration_days
    if max_days:
        horizon = datetime.utcnow() + timedelta(days=int(max_days))
        horizon_ts = int(horizon.replace(tzinfo=timezone.utc).timestamp())
        expire = getattr(user, "expire", None)
        if expire and int(expire) > horizon_ts:
            raise AdminLimitError(
                "max_user_duration",
                f"admin '{admin.username}' allows user durations of at most "
                f"{int(max_days)} days — this expiry exceeds that cap.")
        hold = getattr(user, "on_hold_expire_duration", None)
        if hold and int(hold) > int(max_days) * 86400:
            raise AdminLimitError(
                "max_user_duration",
                f"admin '{admin.username}' allows user durations of at most "
                f"{int(max_days)} days — this on-hold duration exceeds it.")

    clamp_on = bool(admin.clamp_user_expiry) and admin.expire_at is not None
    if clamp_on:
        admin_exp = admin.expire_at
        if admin_exp.tzinfo is None:
            admin_exp = admin_exp.replace(tzinfo=timezone.utc)
        admin_ts = int(admin_exp.timestamp())
        expire = getattr(user, "expire", None)
        if expire and int(expire) > admin_ts:
            user.expire = admin_ts

    # -- enforced templates --------------------------------------------
    enforced = _load_template_ids(admin.allowed_template_ids)
    if not enforced:
        return
    template_id = getattr(user, "template_id", None)
    if not template_id:
        names = ", ".join(str(i) for i in enforced)
        raise AdminLimitError(
            "enforced_templates",
            f"admin '{admin.username}' may only create users from the "
            f"assigned templates (ids: {names}) — template_id is required.")
    if int(template_id) not in enforced:
        raise AdminLimitError(
            "enforced_templates",
            f"template {int(template_id)} is not assigned to admin "
            f"'{admin.username}'.")
    tpl = db.query(UserTemplate).get(int(template_id))
    if tpl is None:
        raise AdminLimitError(
            "enforced_templates",
            f"template {int(template_id)} no longer exists.")
    # LOCKED fields: server wins over the request, always.
    user.data_limit = (tpl.data_limit or None)
    if tpl.expire_duration:
        user.expire = int((datetime.utcnow() +
                           timedelta(seconds=int(tpl.expire_duration)))
                          .replace(tzinfo=timezone.utc).timestamp())
    else:
        user.expire = None
    if tpl.core_access:
        user.core_access = dict(tpl.core_access)
    else:
        user.core_access = {}
    # Xray legacy grants: map the template's inbound rows through the live
    # xray config exactly like UserTemplateResponse does for the UI.
    try:
        from app.models.proxy import ProxyTypes
        tags = {i.tag for i in (tpl.inbounds or [])}
        mapping: dict = {}
        if tags:
            from app import xray as _xray
            for protocol, inbounds in (_xray.config.inbounds_by_protocol or {}).items():
                hit = [i["tag"] for i in inbounds if i.get("tag") in tags]
                if hit:
                    mapping[ProxyTypes(protocol)] = hit
        user.inbounds = mapping or {}
    except Exception:
        user.inbounds = {}


def _enforce_reseller_update_policy(db: Session, dbuser: User,
                                    modify: "UserModify") -> None:
    """f-reseller-policy-1 — the same duration cap / clamp on EDITS."""
    if dbuser.admin_id is None:
        return
    admin = db.query(Admin).get(dbuser.admin_id)
    if admin is None:
        return
    max_days = admin.max_user_duration_days
    new_expire = getattr(modify, "expire", None)  # None = unchanged
    if new_expire:
        if max_days:
            horizon = datetime.utcnow() + timedelta(days=int(max_days))
            if int(new_expire) > int(horizon.replace(tzinfo=timezone.utc).timestamp()):
                raise AdminLimitError(
                    "max_user_duration",
                    f"admin '{admin.username}' allows user durations of at "
                    f"most {int(max_days)} days.")
        if bool(admin.clamp_user_expiry) and admin.expire_at is not None:
            admin_exp = admin.expire_at
            if admin_exp.tzinfo is None:
                admin_exp = admin_exp.replace(tzinfo=timezone.utc)
            if int(new_expire) > int(admin_exp.timestamp()):
                modify.expire = int(admin_exp.timestamp())


def _admin_user_count(db: Session, admin_id: int) -> int:
    return int(db.query(func.count(User.id)).filter(User.admin_id == admin_id).scalar() or 0)


def _check_user_create_limits(db: Session, admin: Optional[Admin], new_data_limit: Optional[int],
                              service_id: Optional[int] = None) -> None:
    """max_users + allocation budget, evaluated while the admin row is
    locked (see _lock_admin_row): the check and the insert below are one
    serialized unit on every supported database."""
    if admin is None:
        return
    if admin.max_users is None and admin.traffic_alloc_limit is None:
        return
    _lock_admin_row(db, admin.id)
    if admin.max_users is not None and _admin_user_count(db, admin.id) >= admin.max_users:
        raise AdminLimitError(
            "max_users",
            f"admin '{admin.username}' reached the user cap "
            f"({admin.max_users}); delete a user or raise the cap first.")
    # §1.3 precedence: with use_service_limits on, a user created INTO a
    # service is governed on the allocation axis by the link's
    # created_traffic cap (§1.4) — the global alloc budget steps back for
    # this user. The consumption axis never steps back (P-2); max_users
    # above always applies.
    if service_id is not None and getattr(admin, "use_service_limits", False):
        return
    if admin.traffic_alloc_limit is not None:
        # f-allocgap-1: a falsy data_limit (None/0 = UNLIMITED) used to skip
        # the budget entirely — a reseller with a 100 GB cap could mint any
        # number of unlimited users. An allocation-capped admin simply
        # cannot grant unlimited users; the cap owner must raise the budget
        # or grant explicit finite limits instead.
        if not new_data_limit:
            raise AdminLimitError(
                "traffic_alloc_limit",
                f"admin '{admin.username}' has an allocation budget "
                f"({admin.traffic_alloc_limit} bytes): unlimited users are "
                "not possible — set a finite data_limit.")
        projected = admin_allocated_traffic(db, admin.id) + int(new_data_limit)
        if projected > admin.traffic_alloc_limit:
            raise AdminLimitError(
                "traffic_alloc_limit",
                f"admin '{admin.username}' allocation budget exceeded: granting "
                f"{int(new_data_limit)} more bytes pushes allocated traffic to "
                f"{projected}, past the {admin.traffic_alloc_limit} byte cap.")


def _check_user_update_limits(db: Session, dbuser: User, new_data_limit: Optional[int]) -> None:
    """Re-validate the allocation budget (under the admin row lock) when a
    user's data_limit changes — edits must not smuggle past the budget."""
    if dbuser.admin_id is None:
        return
    admin = db.query(Admin).get(dbuser.admin_id)
    if admin is None or admin.traffic_alloc_limit is None:
        return
    # §1.3 precedence (the _service_limits_govern predicate): in-service
    # users of a service-limits admin are governed on the allocation
    # axis by their link, not by the global budget.
    if _service_limits_govern(dbuser, admin):
        return
    # f-allocgap-1: same rule as creation — an allocation-capped admin
    # cannot EDIT a user into unlimitedness (0/None) either.
    if not new_data_limit:
        raise AdminLimitError(
            "traffic_alloc_limit",
            f"admin '{admin.username}' has an allocation budget "
            f"({admin.traffic_alloc_limit} bytes): users cannot be made "
            "unlimited — set a finite data_limit.")
    _lock_admin_row(db, admin.id)
    others = db.query(func.coalesce(func.sum(User.data_limit), 0)) \
        .filter(User.admin_id == admin.id, User.id != dbuser.id).scalar()
    projected = int(others or 0) + int(new_data_limit or 0)
    if projected > admin.traffic_alloc_limit:
        raise AdminLimitError(
            "traffic_alloc_limit",
            f"admin '{admin.username}' allocation budget exceeded: the new "
            f"data_limit would push allocated traffic to {projected}, past "
            f"the {admin.traffic_alloc_limit} byte cap.")


def _status_after_cap_revive(dbuser: User) -> UserStatus:
    """The status a cap-suspended user should land on when revived
    (§2 M9): expired beats limited beats active, judged on the user's
    CURRENT expiry/usage — not on how they looked at suspension."""
    from datetime import timezone

    now_ts = datetime.now(timezone.utc).timestamp()
    if dbuser.expire and dbuser.expire <= now_ts:
        return UserStatus.expired
    if dbuser.data_limit and dbuser.used_traffic >= dbuser.data_limit:
        return UserStatus.limited
    return UserStatus.active


def enforce_admin_consumption(db: Session, dbadmin: Admin) -> Dict[str, List[User]]:
    """Reconcile users against the admin's consumption cap (idempotent).

    Over the cap: every ACTIVE user is disabled and flagged
    (``admin_limit_disabled=True``) so they — and only they — are revived
    once usage falls back under the cap (typically after the cap is
    raised). Users an operator disabled manually are never touched.

    Seam map §1.3 composition: this is the CONSUMPTION axis, and it never
    steps back — not even for in-service users of a service-limits admin
    (P-2: spent money is spent; a link can never revive past it). The
    allocation axis lives in ``_check_user_create_limits`` /
    ``_check_user_update_limits`` and steps back there, per-user, under
    the ``_service_limits_govern`` predicate. The two disable markers are
    disjoint (§0.3): this function never reads or writes
    ``service_limit_disabled_at``.
    """
    limit = dbadmin.traffic_consume_limit
    over = limit is not None and admin_lifetime_usage(db, dbadmin.id) >= limit
    suspended: List[User] = []
    reactivated: List[User] = []
    users = db.query(User).filter(User.admin_id == dbadmin.id).all()
    for dbuser in users:
        if over and dbuser.status == UserStatus.active and not dbuser.admin_limit_disabled:
            dbuser.status = UserStatus.disabled
            dbuser.admin_limit_disabled = True
            dbuser.last_status_change = datetime.utcnow()
            suspended.append(dbuser)
        elif not over and dbuser.admin_limit_disabled:
            # §2 M9: revive to the status the user SHOULD have now —
            # while flagged, their expiry may have passed or their own
            # data limit been blown; the old branch flipped everyone
            # straight to active and served traffic until the next
            # review tick noticed.
            dbuser.admin_limit_disabled = False
            dbuser.status = _status_after_cap_revive(dbuser)
            dbuser.last_status_change = datetime.utcnow()
            reactivated.append(dbuser)
    if suspended or reactivated:
        db.commit()
    return {"suspended": suspended, "reactivated": reactivated}


def create_user(db: Session, user: UserCreate, admin: Admin = None) -> User:
    """
    Creates a new user with provided details.

    Args:
        db (Session): Database session.
        user (UserCreate): User creation details.
        admin (Admin, optional): Admin associated with the user.

    Returns:
        User: The created user object.
    """
    # Seam §2.5 corollary: a soft-deleted namesake must not block reuse
    # of the username. Before Block B, remove_user hard-deleted, so
    # recreate-after-delete always worked (bots, shops and the admin
    # API rely on that cycle); the funnel now keeps the row, so create
    # purges the deleted namesake first. The deleted-usage credit was
    # already written by the funnel at deletion time — purging here
    # never credits twice.
    _namesake = get_user(db, user.username)
    if _namesake is not None and _namesake.status == UserStatus.deleted:
        purge_user(db, _namesake)

    # f-reseller-policy-1: template lock / duration cap / expiry clamp run
    # first — they may MUTATE the request (template's quota wins), and the
    # budget below must validate the final values.
    _enforce_reseller_user_policy(db, admin, user)
    # Governance gate FIRST (under the admin row lock) — never insert a
    # user that violates the admin's caps, never partially apply one.
    _check_user_create_limits(db, admin, user.data_limit or None,
                              service_id=getattr(user, "service_id", None))

    excluded_inbounds_tags = user.excluded_inbounds
    proxies = []
    for proxy_type, settings in user.proxies.items():
        excluded_inbounds = [
            get_or_create_inbound(db, tag) for tag in excluded_inbounds_tags[proxy_type]
        ]
        proxies.append(
            Proxy(type=proxy_type.value,
                  settings=settings.dict(no_obj=True),
                  excluded_inbounds=excluded_inbounds)
        )

    # C-2 write projection: an explicit kbps value collapses the Mbps
    # pair symmetrically (ceil to whole Mbps on both directions).
    download_mbps = int(user.download_limit_mbps or 0)
    upload_mbps = int(user.upload_limit_mbps or 0)
    if getattr(user, "speed_limit_kbps", None) is not None:
        download_mbps = upload_mbps = -(-int(user.speed_limit_kbps) // 1000)

    dbuser = User(
        username=user.username,
        proxies=proxies,
        status=user.status,
        data_limit=(user.data_limit or None),
        ip_limit=(user.ip_limit or None),
        device_limit=(user.device_limit or None),
        download_limit_mbps=download_mbps,
        upload_limit_mbps=upload_mbps,
        expire=(user.expire or None),
        admin=admin,
        data_limit_reset_strategy=user.data_limit_reset_strategy,
        note=user.note,
        on_hold_expire_duration=(user.on_hold_expire_duration or None),
        on_hold_timeout=(user.on_hold_timeout or None),
        auto_delete_in_days=user.auto_delete_in_days,
        # f-templink-1: remember the creation template (enforced or not)
        template_id=(getattr(user, "template_id", None) or None),
        # Rebecca Clients (C-3/C-7/C-6): key + contacts + label group.
        credential_key=(getattr(user, "credential_key", None) or None),
        telegram_id=(getattr(user, "telegram_id", None) or None),
        contact_number=(getattr(user, "contact_number", None) or None),
        group_id=(getattr(user, "group_id", None) or None),
        next_plans=_next_plan_rows(user),
    )
    db.add(dbuser)
    db.flush()
    _replace_user_tags(db, dbuser, getattr(user, "tags", None))
    _apply_flow(dbuser, getattr(user, "flow", None))
    db.commit()
    db.refresh(dbuser)
    return dbuser


def _next_plan_rows(user) -> List["NextPlan"]:
    """Build NextPlan rows from a create/modify payload (C-1): the
    ``next_plans`` list wins verbatim (positions re-stamped in order);
    the legacy singular field becomes the single head rule."""
    plans = getattr(user, "next_plans", None)
    if plans is not None:
        return [
            NextPlan(
                data_limit=p.data_limit,
                expire=p.expire,
                add_remaining_traffic=p.add_remaining_traffic,
                fire_on_either=p.fire_on_either,
                increase_data_limit=p.increase_data_limit,
                start_on_first_connect=p.start_on_first_connect,
                trigger_on=(p.trigger_on or "either"),
                position=i,
            )
            for i, p in enumerate(plans)
        ]
    single = getattr(user, "next_plan", None)
    if single is not None:
        return [NextPlan(
            data_limit=single.data_limit,
            expire=single.expire,
            add_remaining_traffic=single.add_remaining_traffic,
            fire_on_either=single.fire_on_either,
            increase_data_limit=single.increase_data_limit,
            start_on_first_connect=single.start_on_first_connect,
            trigger_on=(single.trigger_on or "either"),
            position=0,
        )]
    return []


def _replace_user_tags(db: Session, dbuser: User,
                       tags: Optional[List[str]]) -> None:
    """Replace a user's label tags (None = leave untouched). Tag names
    are normalized like Rebecca's: trimmed, de-duplicated, case kept."""
    if tags is None:
        return
    from app.db.models import UserTag

    wanted: List[str] = []
    for raw in tags:
        tag = str(raw).strip()
        if tag and tag not in wanted:
            wanted.append(tag)
    db.query(UserTag).filter(UserTag.user_id == dbuser.id).delete(
        synchronize_session=False)
    for tag in wanted:
        db.add(UserTag(user_id=dbuser.id, tag=tag))
    db.flush()


def _apply_flow(dbuser: User, flow: Optional[str]) -> None:
    """C-4 write side: a top-level ``flow`` lands in the VLESS proxy
    settings (the one storage); None leaves the stored value alone."""
    if flow is None:
        return
    for proxy in dbuser.proxies:
        if getattr(proxy.type, "value", proxy.type) == "vless":
            settings = dict(proxy.settings or {})
            if flow:
                settings["flow"] = flow
            else:
                settings.pop("flow", None)
            proxy.settings = settings


class DeleteCapError(Exception):
    """The delete funnel refused: the owner's service link has the
    delete-usage cap enabled and this user's lifetime credit would push
    ``deleted_users_usage`` past it (Rebecca's canDeleteUserByTrafficCap,
    seam map §2.5 step 1)."""


def delete_user_funnel(db: Session, dbuser: User, *, actor=None,
                       runtime=None) -> bool:
    """THE only deletion entry (seam map §2.5). Soft delete: the legacy
    row STAYS with status ``deleted``; revocation is the deletion event
    for the engine. Returns True when this call performed the deletion,
    False when the user was already deleted (a no-op — that guard is
    what makes the deleted-usage credit exactly-once a property of the
    funnel, not of its callers).

    Steps: (1) delete-usage cap gate on the owner's link; (2) the status
    flip commits FIRST — it is the exactly-once guard; the credit write
    (3) runs only in the call that flipped, so a retry can never credit
    twice (the two stores cannot share one transaction; the flip-first
    order makes the failure direction under-credit, never double);
    (4) revocation across the bridge: the platform projection is
    REMOVED (driver delete per account + account rows + mirror row,
    ``provisioning.remove_user``) — the pre-Block-B engine contract
    for deletion, which the admin-API tests pin; the tombstone lives
    in the legacy store only, and node payloads drop the user because
    no account rows remain (R-DP3). The legacy Xray client removal
    stays with the callers that own an xray handle (routers/jobs),
    exactly as before."""
    if dbuser.status == UserStatus.deleted:
        return False

    from app.platform import services as _services

    if runtime is None:
        runtime = _services.platform_runtime()
    sf = None if runtime is None else runtime.session_factory

    credit = int(dbuser.lifetime_used_traffic or 0)
    if (sf is not None and dbuser.admin_id is not None
            and dbuser.service_id is not None):
        link = _services.get_link(sf, dbuser.admin_id, dbuser.service_id)
        if (link is not None and link["delete_user_usage_limit_enabled"]
                and link["delete_user_usage_limit"] is not None
                and int(link["deleted_users_usage"] or 0) + credit
                > int(link["delete_user_usage_limit"])):
            raise DeleteCapError(
                f"Deleting '{dbuser.username}' would exceed the "
                f"delete-usage cap for this service "
                f"({link['delete_user_usage_limit']} bytes).")

    dbuser.status = UserStatus.deleted
    dbuser.last_status_change = datetime.utcnow()
    # A deleted user has no bandwidth to shape: zero the Mbps pair in
    # the same commit, so the platform mirror converges to (0, 0)
    # during revocation and the host limiter's desired set (platform
    # UserModel rows, app/platform/bandwidth.py _desired) never
    # engages tc for a deleted account.
    dbuser.download_limit_mbps = 0
    dbuser.upload_limit_mbps = 0
    db.commit()
    db.refresh(dbuser)

    if sf is not None:
        _services.record_deleted_user_credit(
            sf, admin_id=dbuser.admin_id, service_id=dbuser.service_id,
            credit=credit)

    if runtime is not None:
        from app.platform import provisioning
        from app.utils import job_loop

        job_loop.run(provisioning.remove_user(runtime, dbuser.username))
    return True


def purge_user(db: Session, dbuser: User, *, runtime=None) -> None:
    """The ONLY hard delete (seam map §2.5 step 5): physically removes a
    (soft-deleted) user's platform projection + accounts and the legacy
    row. Called by the autodelete job past the retention window and by
    the create-rollback path for a user that was never announced.
    Nothing else hard-deletes a user."""
    from app.db.models import UserTag
    from app.platform import services as _services

    if runtime is None:
        runtime = _services.platform_runtime()
    if runtime is not None:
        from app.platform import provisioning
        from app.utils import job_loop

        job_loop.run(provisioning.remove_user(runtime, dbuser.username))
    # Label tags are plain-integer rows (§2.7): the funnel owns cleanup.
    db.query(UserTag).filter(UserTag.user_id == dbuser.id).delete(
        synchronize_session=False)
    db.delete(dbuser)
    db.commit()


def purge_deleted_users(db: Session) -> List[User]:
    """Retention purge for the autodelete job: ``deleted`` rows whose
    per-user (or global) auto-delete window has passed since the status
    flip are physically removed via :func:`purge_user`. Negative window
    = never purge."""
    from app.db.models import User as _User

    auto_delete = coalesce(_User.auto_delete_in_days, USERS_AUTODELETE_DAYS)
    rows = db.query(_User, auto_delete).filter(
        auto_delete >= 0,
        _User.status == UserStatus.deleted,
        _User.last_status_change.isnot(None),
    ).options(joinedload(_User.admin)).all()
    now = datetime.utcnow()
    doomed = [user for (user, days) in rows
              if user.last_status_change + timedelta(days=days) <= now]
    for user in doomed:
        purge_user(db, user)
    return doomed


def remove_user(db: Session, dbuser: User) -> User:
    """Legacy name, funnel semantics (seam map §2.5): soft-deletes the
    user through :func:`delete_user_funnel`. Hard removal lives in
    :func:`purge_user` and nowhere else."""
    delete_user_funnel(db, dbuser)
    return dbuser


def remove_users(db: Session, dbusers: List[User]):
    """Bulk legacy name — every user goes through the delete funnel."""
    for dbuser in dbusers:
        delete_user_funnel(db, dbuser)
    return


def update_user(db: Session, dbuser: User, modify: UserModify) -> User:
    """
    Updates a user with new details.

    Args:
        db (Session): Database session.
        dbuser (User): The user object to be updated.
        modify (UserModify): New details for the user.

    Returns:
        User: The updated user object.
    """
    added_proxies: Dict[ProxyTypes, Proxy] = {}
    # f-xrayclear-1: None = field omitted (no change); {} = remove every
    # protocol. The old truthiness test made an explicit empty mapping mean
    # "no change", so the dashboard could never take the last Xray protocol
    # off a user.
    if modify.proxies is not None:
        for proxy_type, settings in modify.proxies.items():
            dbproxy = db.query(Proxy) \
                .where(Proxy.user == dbuser, Proxy.type == proxy_type) \
                .first()
            if dbproxy:
                existing_settings = dict(dbproxy.settings or {})
                new_settings = settings.dict(no_obj=True)
                # Preserve existing proxy credentials (id/uuid, password, method, flow)
                # so editing a user's limits or status never mutates their keys/passwords.
                if existing_settings.get("id"):
                    new_settings["id"] = existing_settings["id"]
                if existing_settings.get("password"):
                    new_settings["password"] = existing_settings["password"]
                if existing_settings.get("method") and not new_settings.get("method"):
                    new_settings["method"] = existing_settings["method"]
                if existing_settings.get("flow") and not new_settings.get("flow"):
                    new_settings["flow"] = existing_settings["flow"]
                dbproxy.settings = new_settings
            else:
                new_proxy = Proxy(type=proxy_type, settings=settings.dict(no_obj=True))
                dbuser.proxies.append(new_proxy)
                added_proxies.update({proxy_type: new_proxy})
        for proxy in dbuser.proxies:
            if proxy.type not in modify.proxies:
                db.delete(proxy)
    if modify.inbounds is not None:
        for proxy_type, tags in modify.excluded_inbounds.items():
            dbproxy = db.query(Proxy) \
                .where(Proxy.user == dbuser, Proxy.type == proxy_type) \
                .first() or added_proxies.get(proxy_type)
            if dbproxy:
                dbproxy.excluded_inbounds = [get_or_create_inbound(db, tag) for tag in tags]

    if modify.status is not None:
        dbuser.status = modify.status
        # §2 M9: an operator's explicit status decision supersedes the
        # consumption-cap flag — otherwise the next cap revive would
        # silently undo a deliberate disable of a flagged user (and a
        # deliberate reactivation would never be re-suspended).
        dbuser.admin_limit_disabled = False

    # Limit updates: None (field absent) = keep; 0 = explicit unlimited.
    if modify.ip_limit is not None:
        dbuser.ip_limit = (modify.ip_limit or None)
    if modify.device_limit is not None:
        dbuser.device_limit = (modify.device_limit or None)
    if modify.download_limit_mbps is not None:
        dbuser.download_limit_mbps = int(modify.download_limit_mbps)
    if modify.upload_limit_mbps is not None:
        dbuser.upload_limit_mbps = int(modify.upload_limit_mbps)

    if modify.data_limit is not None:
        # Governance: the admin's allocation budget must still hold.
        _check_user_update_limits(db, dbuser, modify.data_limit or None)
        dbuser.data_limit = (modify.data_limit or None)
        if dbuser.status not in (UserStatus.expired, UserStatus.disabled):
            if not dbuser.data_limit or dbuser.used_traffic < dbuser.data_limit:
                if dbuser.status != UserStatus.on_hold:
                    dbuser.status = UserStatus.active

                for percent in sorted(NOTIFY_REACHED_USAGE_PERCENT, reverse=True):
                    if not dbuser.data_limit or (calculate_usage_percent(
                            dbuser.used_traffic, dbuser.data_limit) < percent):
                        reminder = get_notification_reminder(db, dbuser.id, ReminderType.data_usage, threshold=percent)
                        if reminder:
                            delete_notification_reminder(db, reminder)

            else:
                dbuser.status = UserStatus.limited

    if modify.expire is not None:
        # f-reseller-policy-1: duration cap / admin-expiry clamp on edits
        # (may rewrite modify.expire before it lands).
        _enforce_reseller_update_policy(db, dbuser, modify)
        dbuser.expire = (modify.expire or None)
        if dbuser.status in (UserStatus.active, UserStatus.expired):
            if not dbuser.expire or dbuser.expire > datetime.now(timezone.utc).timestamp():
                dbuser.status = UserStatus.active
                for days_left in sorted(NOTIFY_DAYS_LEFT):
                    if not dbuser.expire or (calculate_expiration_days(
                            dbuser.expire) > days_left):
                        reminder = get_notification_reminder(
                            db, dbuser.id, ReminderType.expiration_date, threshold=days_left)
                        if reminder:
                            delete_notification_reminder(db, reminder)
            else:
                dbuser.status = UserStatus.expired

    if modify.note is not None:
        dbuser.note = modify.note or None

    if modify.data_limit_reset_strategy is not None:
        dbuser.data_limit_reset_strategy = modify.data_limit_reset_strategy.value

    if modify.on_hold_timeout is not None:
        dbuser.on_hold_timeout = modify.on_hold_timeout

    if modify.on_hold_expire_duration is not None:
        dbuser.on_hold_expire_duration = modify.on_hold_expire_duration

    # C-1 next plans (seam §2.6): an explicit list replaces the queue
    # whole (an empty list is the operator editing the plans away); the
    # legacy singular field replaces the HEAD rule only, leaving queued
    # rules untouched; both absent = plans untouched. A plan row is
    # otherwise deleted only when it is APPLIED (reset_user_by_next).
    if getattr(modify, "next_plans", None) is not None:
        dbuser.next_plans = _next_plan_rows(modify)
    elif modify.next_plan is not None:
        head = NextPlan(
            data_limit=modify.next_plan.data_limit,
            expire=modify.next_plan.expire,
            add_remaining_traffic=modify.next_plan.add_remaining_traffic,
            fire_on_either=modify.next_plan.fire_on_either,
            increase_data_limit=modify.next_plan.increase_data_limit,
            start_on_first_connect=modify.next_plan.start_on_first_connect,
            trigger_on=(modify.next_plan.trigger_on or "either"),
            position=0,
        )
        tail = [p for p in list(dbuser.next_plans)[1:]]
        for i, plan in enumerate(tail):
            plan.position = i + 1
        dbuser.next_plans = [head, *tail]

    # Rebecca Clients fields (C-3/C-7/C-6/C-4/C-2): None = no change.
    if getattr(modify, "credential_key", None) is not None:
        dbuser.credential_key = modify.credential_key or None
    if getattr(modify, "telegram_id", None) is not None:
        dbuser.telegram_id = modify.telegram_id or None
    if getattr(modify, "contact_number", None) is not None:
        dbuser.contact_number = modify.contact_number or None
    if getattr(modify, "group_id", None) is not None:
        dbuser.group_id = modify.group_id or None
    _replace_user_tags(db, dbuser, getattr(modify, "tags", None))
    _apply_flow(dbuser, getattr(modify, "flow", None))
    if getattr(modify, "speed_limit_kbps", None) is not None:
        collapsed = -(-int(modify.speed_limit_kbps) // 1000)
        dbuser.download_limit_mbps = collapsed
        dbuser.upload_limit_mbps = collapsed

    dbuser.edit_at = datetime.utcnow()

    db.commit()
    db.refresh(dbuser)
    return dbuser


class ServiceAssignmentError(Exception):
    """A service assignment was refused or its grant translation failed
    (seam map §1.2) — surfaced loudly at write time, never drifted past."""


def _service_limits_govern(dbuser: Optional[User], admin: Optional[Admin]) -> bool:
    """§1.3 predicate: per-service link caps govern this user when the
    owning admin opted in (``use_service_limits``) AND the user is in a
    service. Used by the allocation-axis skip below."""
    return bool(
        admin is not None
        and getattr(admin, "use_service_limits", False)
        and dbuser is not None
        and getattr(dbuser, "service_id", None) is not None
    )


def _rebuild_legacy_service_proxies(db: Session, dbuser: User,
                                    legacy_tags: List[str]) -> None:
    """§1.2 step 2 (legacy Xray side): the user's proxy rows become
    exactly the protocols present among the service's legacy-core
    rhosts, and each row's excluded_inbounds becomes every legacy
    inbound tag of that protocol NOT in the service — so the legacy
    ``User.inbounds`` property yields exactly the service's Xray set.
    Existing rows keep their settings (credentials never rotate here);
    a service with no legacy rhost removes all proxy rows."""
    from app import xray as _xray

    by_protocol: Dict[str, List[str]] = {}
    for protocol, inbounds in (_xray.config.inbounds_by_protocol or {}).items():
        tags = [i["tag"] for i in inbounds if i["tag"] in legacy_tags]
        if tags:
            by_protocol[getattr(protocol, "value", protocol)] = tags

    wanted = set(by_protocol)
    for proxy in list(dbuser.proxies):
        ptype = getattr(proxy.type, "value", proxy.type)
        if ptype not in wanted:
            db.delete(proxy)
            dbuser.proxies.remove(proxy)
    present = {getattr(p.type, "value", p.type) for p in dbuser.proxies}
    for protocol, tags in by_protocol.items():
        if protocol not in present:
            settings = ProxyTypes(protocol).settings_model().dict(no_obj=True)
            if getattr(dbuser, "credential_key", None):
                # Key-managed user: new rows materialize from the key,
                # never random (service-only gate made this the only
                # creation path, so derivation must hold here too).
                from app.platform import credentials as _credentials
                if protocol in _credentials.XRAY_FAMILY:
                    settings = _credentials.materialize_settings(
                        dbuser.credential_key, dbuser.username, protocol,
                        base=settings)
            dbuser.proxies.append(Proxy(type=protocol, settings=settings))
    db.flush()
    for proxy in dbuser.proxies:
        ptype = getattr(proxy.type, "value", proxy.type)
        all_tags = [i["tag"] for i in
                    (_xray.config.inbounds_by_protocol or {}).get(ptype, [])]
        excluded = [t for t in all_tags if t not in by_protocol.get(ptype, [])]
        proxy.excluded_inbounds = [
            get_or_create_inbound(db, tag) for tag in excluded]


def push_legacy_xray_user(dbuser: User) -> None:
    """Best-effort hot-push of one user onto the RUNNING legacy Xray core.

    The provisioning bridge deliberately skips the legacy xray driver
    (legacy membership lives in the proxy rows), so whoever rebuilds
    those rows must also tell the live core — otherwise a service edit
    delivers the new link while the core keeps serving the old inbound
    set until a manual restart (and a removal never revokes live).
    Enabled per the §0.3 decision → ``update_user`` (alter on the
    current inbound set + remove from every other); disabled →
    ``remove_user``. A core that is absent/unreachable never undoes
    the DB-side change: log and move on (the next core restart
    re-derives membership from the DB via ``include_db_users``)."""
    try:
        from app import xray as _xray
        from app.platform import provisioning

        # on_hold users live in the core config too (include_db_users
        # includes them; first connect activates) — a service edit must
        # not evict them, only refresh their inbound set. Markers still
        # cut them, exactly like active users.
        status = getattr(getattr(dbuser, "status", None), "value",
                         getattr(dbuser, "status", None))
        on_hold_live = (
            status == "on_hold"
            and not bool(getattr(dbuser, "admin_limit_disabled", False))
            and getattr(dbuser, "service_limit_disabled_at", None) is None
        )
        if provisioning.account_enabled(dbuser) or on_hold_live:
            _xray.operations.update_user(dbuser)
        else:
            _xray.operations.remove_user(dbuser)
    except Exception:  # noqa: BLE001 — xray core may be absent (tests)
        from app import logger

        logger.warning("legacy xray hot-push failed for %s",
                       dbuser.username, exc_info=True)


def set_user_service(db: Session, dbuser: User, service_id: Optional[int],
                     runtime=None) -> User:
    """The ONLY writer of ``users.service_id`` (seam map §1.2).

    Dashboard, bots, bulk ``change_service`` and service delete-transfer
    all call this. Per call: (1) write the legacy column; (2) rebuild
    the legacy Xray side; (3) cross the bridge in FULL-STATE mode
    (O-4); (4) assert the resulting grants equal the derivation —
    a partial translation raises here instead of drifting (R-DP1).
    Finally the old and new links reconcile (§1.4 trigger (d)) and
    the user is hot-pushed onto the running legacy Xray core — the
    bridge skips the legacy driver, so without this the live core
    serves the pre-edit inbound set until a manual restart.

    ``service_id=None`` ends service management: the membership column
    clears and the mirror re-syncs, but the current access shape is
    left untouched (grants become operator-managed again, C-9)."""
    from app.platform import services as _services

    if runtime is None:
        runtime = _services.platform_runtime()
    sf = None if runtime is None else runtime.session_factory

    old_service_id = dbuser.service_id
    old_admin_id = dbuser.admin_id

    if service_id is not None and sf is not None:
        if _services.get_service(sf, service_id) is None:
            raise ServiceAssignmentError(
                f"service {service_id} does not exist")
        # users_limit gate (§1.3): refused at write time, never a
        # reconcile action. Only when the owner's flag is on.
        admin = db.query(Admin).get(dbuser.admin_id) if dbuser.admin_id else None
        if admin is not None and admin.use_service_limits:
            link = _services.get_link(sf, admin.id, service_id)
            if link is not None and link["users_limit"] is not None:
                count = db.query(func.count(User.id)).filter(
                    User.service_id == service_id,
                    User.admin_id == admin.id,
                    User.id != dbuser.id,
                ).scalar() or 0
                # status != deleted counted too while the enum lacks the
                # member (Block B adds it); deleted rows are excluded by
                # the funnel keeping service_id only on live rows.
                if int(count) >= int(link["users_limit"]):
                    raise AdminLimitError(
                        "users_limit",
                        f"admin '{admin.username}' reached the user cap "
                        f"({link['users_limit']}) for this service.")

    dbuser.service_id = service_id

    legacy_tags: List[str] = []
    if service_id is not None and sf is not None:
        for member in _services.service_rhosts(sf, service_id):
            rhost = member["rhost"]
            if rhost["core_id"] != _services.LEGACY_CORE_ID:
                continue
            if _services.rhost_effective_disabled(sf, rhost):
                continue
            legacy_tags.append(rhost["inbound_tag"])
        _rebuild_legacy_service_proxies(db, dbuser, legacy_tags)
    db.commit()
    db.refresh(dbuser)
    # The bridge runs on the job loop (another thread): eagerly load the
    # relationships provisioning reads (admin, proxies + their excluded
    # inbounds) while this session is alive — a lazy load after the
    # commit-expiry would detach-fail across the thread boundary.
    _ = dbuser.admin
    for _proxy in dbuser.proxies:
        _ = _proxy.excluded_inbounds

    if runtime is not None:
        from app.platform import provisioning
        from app.utils import job_loop

        grants = provisioning.derive_service_grants(runtime, dbuser)
        if grants is None:
            job_loop.run(provisioning.sync_user(runtime, dbuser, None))
        else:
            job_loop.run(provisioning.sync_user(
                runtime, dbuser, grants, revoke_missing=True))
            # §1.2 step 4 — completeness assertion (R-DP1).
            actual = job_loop.run(provisioning.grants_of(runtime, dbuser.username))
            expected = {c: sorted(set(t)) for c, t in grants.items() if t}
            got = {c: sorted(set(t)) for c, t in actual.items() if t}
            if got != expected:
                raise ServiceAssignmentError(
                    f"service grant translation incomplete for "
                    f"'{dbuser.username}': derived {expected}, "
                    f"provisioned {got}")
        # §1.4 trigger (d): reconcile the old and the new link.
        pairs = {(old_admin_id, old_service_id),
                 (dbuser.admin_id, service_id)}
        for admin_id, svc_id in pairs:
            if admin_id is not None and svc_id is not None:
                job_loop.run(_services.reconcile_service_link(
                    runtime, admin_id, svc_id))
    # Hot-push onto the running legacy core (best-effort). The
    # reconcile above may have flipped the §0.3 markers in another
    # session — expire them so the enablement decision reads the
    # post-reconcile state, never re-adding a just-suspended member.
    try:
        db.expire(dbuser, ["status", "admin_limit_disabled",
                           "service_limit_disabled_at"])
    except Exception:  # noqa: BLE001 — detached row: push as-is
        pass
    push_legacy_xray_user(dbuser)
    return dbuser


def bridge_platform_status(dbuser: User) -> None:
    """Converge one user's legacy status onto the platform projection.

    Bug hunt §2 H3: governance transitions (consumption-cap suspend /
    revive) used to restart only the legacy Xray core — the platform
    account ``enabled`` flags that platform cores and nodes enforce were
    never updated, so a suspended reseller's users kept working on every
    non-Xray core indefinitely (and revived users stayed dead there).
    Every status-changing path must push the user through
    ``provisioning.sync_user``; this is the shared helper for the ones
    that live outside the reset funnel. Best-effort by design: no
    runtime (bare legacy stack) = legacy-only behaviour, and a bridge
    failure never undoes the governance change itself."""
    from app.platform import services as _services

    runtime = _services.platform_runtime()
    if runtime is None:
        return
    try:
        from app.platform import provisioning
        from app.utils import job_loop

        _ = dbuser.admin
        for _proxy in dbuser.proxies:
            _ = _proxy.excluded_inbounds

        job_loop.run(provisioning.sync_user(runtime, dbuser, None))
    except Exception:  # noqa: BLE001 — a bridge failure never undoes governance
        from app import logger

        logger.warning("platform status bridge failed for %s",
                       dbuser.username, exc_info=True)


def _after_reset_bridge(dbuser: User) -> None:
    """The reset funnel's cross-store half (seam map §2.6 (i)/(ii)).

    §2 M2 absorbed: a reset zeroes BOTH stores in one pass — the legacy
    ``used_traffic`` (the caller's job, already committed) plus the
    platform quota ledger — and re-syncs the projection, so the legacy
    API, the bots and the jobs (which all enter here, not at the router)
    can no longer leave the platform side counting the old period.
    §1.5: a member user's reset also accrues ``created_traffic`` on the
    owner's link (+= the data_limit at reset time). Best-effort by
    design: no runtime (bare legacy stack) = legacy-only reset, exactly
    the pre-platform behaviour."""
    from app.platform import services as _services

    runtime = _services.platform_runtime()
    if runtime is None:
        return
    if (dbuser.service_id is not None and dbuser.admin_id is not None
            and dbuser.data_limit):
        _services.accrue_created_traffic(
            runtime.session_factory, dbuser.admin_id, dbuser.service_id,
            int(dbuser.data_limit))
    try:
        from app.platform import provisioning
        from app.utils import job_loop

        _ = dbuser.admin
        for _proxy in dbuser.proxies:
            _ = _proxy.excluded_inbounds

        async def _converge():
            platform_id = await provisioning.sync_user(runtime, dbuser, None)
            await runtime.quota.reset(platform_id)

        job_loop.run(_converge())
    except Exception:  # noqa: BLE001 — a bridge failure never undoes a reset
        from app import logger

        logger.warning("reset bridge failed for %s", dbuser.username,
                       exc_info=True)


def reset_user_data_usage(db: Session, dbuser: User) -> User:
    """
    Resets the data usage of a user and logs the reset.

    The shared reset funnel (seam map §2.6): manual reset, the periodic
    job and bulk reset all pass through here. R-4: queued next plans
    SURVIVE a reset — plan rows are deleted only when applied
    (:func:`reset_user_by_next`) or explicitly edited away. (This fixes
    bug hunt §2 M3, whose deletion lived exactly here.)

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose data usage is to be reset.

    Returns:
        User: The updated user object.
    """
    usage_log = UserUsageResetLogs(
        user=dbuser,
        used_traffic_at_reset=dbuser.used_traffic,
    )
    db.add(usage_log)

    dbuser.used_traffic = 0
    dbuser.node_usages.clear()
    # Bug hunt §2 H4: this guard used to read ``(UserStatus.expired or
    # UserStatus.disabled)`` — a one-element expression that only ever
    # named ``expired``, so a usage reset silently reactivated DISABLED
    # users (an operator's deliberate disable undone by a routine reset).
    # Item 6: ON_HOLD was still missing — resetting usage silently
    # started an on-hold user's clock (Rebecca keeps on-hold across a
    # reset; only a limited/active user reactivates). Deleted rows are
    # never resurrected either.
    if dbuser.status not in (UserStatus.expired, UserStatus.disabled,
                             UserStatus.on_hold, UserStatus.deleted):
        dbuser.status = UserStatus.active.value

    db.add(dbuser)

    db.commit()
    db.refresh(dbuser)
    _after_reset_bridge(dbuser)
    return dbuser


def reset_user_by_next(db: Session, dbuser: User) -> Optional[User]:
    """
    Applies the HEAD next-plan rule (seam map §2.6, C-1): writes a usage
    reset log, zeroes usage, sets the plan's data_limit/expire,
    reactivates, and consumes exactly the head row — the rest of the
    queue shifts up. Returns None when the user has no queued plan.

    Data-limit arithmetic (guards fix the §2 M5 None-arithmetic crash):
      * ``increase_data_limit``: new = current + plan (an unlimited
        current limit stays unlimited);
      * ``add_remaining_traffic``: new = plan's limit (legacy semantics —
        the plan's figure is the whole new allowance);
      * otherwise: new = plan + remaining (current − used), where an
        unlimited current limit contributes no remaining.
    A next-plan application is also a usage reset for §1.5 purposes:
    ``created_traffic`` accrues the NEW data_limit via the shared
    after-reset bridge, which also zeroes the platform quota (§2 M2).
    """

    plans = list(dbuser.next_plans)
    if not plans:
        return None
    plan = plans[0]

    usage_log = UserUsageResetLogs(
        user=dbuser,
        used_traffic_at_reset=dbuser.used_traffic,
    )
    db.add(usage_log)

    dbuser.node_usages.clear()
    dbuser.status = UserStatus.active.value

    if plan.increase_data_limit:
        if dbuser.data_limit is not None and plan.data_limit is not None:
            dbuser.data_limit = dbuser.data_limit + plan.data_limit
    elif plan.add_remaining_traffic:
        dbuser.data_limit = plan.data_limit
    elif dbuser.data_limit is None:
        dbuser.data_limit = plan.data_limit
    else:
        dbuser.data_limit = plan.data_limit + \
            (dbuser.data_limit - dbuser.used_traffic)
    dbuser.expire = plan.expire

    dbuser.used_traffic = 0
    remaining = plans[1:]
    for i, queued in enumerate(remaining):
        queued.position = i
    dbuser.next_plans = remaining
    db.add(dbuser)

    db.commit()
    db.refresh(dbuser)
    _after_reset_bridge(dbuser)
    return dbuser


def revoke_user_sub(db: Session, dbuser: User) -> User:
    """
    Revokes the subscription of a user and updates proxies settings.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose subscription is to be revoked.

    Returns:
        User: The updated user object.
    """
    dbuser.sub_revoked_at = datetime.utcnow()

    if dbuser.credential_key:
        # Key-managed user (§2.3): rotate the KEY — every derived
        # Xray-family credential and the key subscription URL die with
        # the old key and are re-materialized from the new one in the
        # same operation. (Non-Xray account secrets are re-issued by the
        # per-core revoke path, exactly as before.)
        from app.platform import credentials as _credentials

        dbuser.credential_key = _credentials.generate_credential_key()
        db.commit()
        for proxy in dbuser.proxies:
            ptype = getattr(proxy.type, "value", proxy.type)
            if ptype in _credentials.XRAY_FAMILY:
                proxy.settings = _credentials.materialize_settings(
                    dbuser.credential_key, dbuser.username, ptype,
                    base=dict(proxy.settings or {}))
        db.commit()
        db.refresh(dbuser)
        return dbuser

    user = UserResponse.model_validate(dbuser)
    for proxy_type, settings in user.proxies.copy().items():
        settings.revoke()
        user.proxies[proxy_type] = settings
    dbuser = update_user(db, dbuser, user)

    db.commit()
    db.refresh(dbuser)
    return dbuser


def update_user_sub(db: Session, dbuser: User, user_agent: str) -> User:
    """
    Updates the user's subscription details.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose subscription is to be updated.
        user_agent (str): The user agent string to update.

    Returns:
        User: The updated user object.
    """
    dbuser.sub_updated_at = datetime.utcnow()
    dbuser.sub_last_user_agent = user_agent

    db.commit()
    db.refresh(dbuser)
    return dbuser


def reset_all_users_data_usage(db: Session, admin: Optional[Admin] = None):
    """
    Resets the data usage for all users or users under a specific admin.

    Args:
        db (Session): Database session.
        admin (Optional[Admin]): Admin to filter users by, if any.
    """
    query = get_user_queryset(db)

    if admin:
        query = query.filter(User.admin == admin)

    for dbuser in query.all():
        dbuser.used_traffic = 0
        if dbuser.status not in [UserStatus.on_hold, UserStatus.expired, UserStatus.disabled]:
            dbuser.status = UserStatus.active
        dbuser.usage_logs.clear()
        dbuser.node_usages.clear()
        # R-4: bulk reset never touches plan rows either (§2.6).
        db.add(dbuser)

    db.commit()

    # §2 M2: the platform quota ledger zeroes too (best-effort, as in
    # the per-user funnel — no runtime means a legacy-only panel).
    from app.platform import services as _services

    runtime = _services.platform_runtime()
    if runtime is not None:
        try:
            from app.utils import job_loop

            async def _reset_all_quotas():
                for row in runtime.users.list_users(limit=100000):
                    await runtime.quota.reset(row.id)

            job_loop.run(_reset_all_quotas())
        except Exception:  # noqa: BLE001
            from app import logger

            logger.warning("bulk reset platform pass failed", exc_info=True)


def disable_all_active_users(db: Session, admin: Optional[Admin] = None):
    """
    Disable all active users or users under a specific admin.

    Args:
        db (Session): Database session.
        admin (Optional[Admin]): Admin to filter users by, if any.
    """
    query = db.query(User).filter(User.status.in_((UserStatus.active, UserStatus.on_hold)))
    if admin:
        query = query.filter(User.admin == admin)

    query.update({User.status: UserStatus.disabled, User.last_status_change: datetime.utcnow()}, synchronize_session=False)

    db.commit()


def activate_all_disabled_users(db: Session, admin: Optional[Admin] = None):
    """
    Activate all disabled users or users under a specific admin.

    Args:
        db (Session): Database session.
        admin (Optional[Admin]): Admin to filter users by, if any.
    """
    query_for_active_users = db.query(User).filter(User.status == UserStatus.disabled)
    query_for_on_hold_users = db.query(User).filter(
        and_(
            User.status == UserStatus.disabled, User.expire.is_(
                None), User.on_hold_expire_duration.isnot(None), User.online_at.is_(None)
        ))
    if admin:
        query_for_active_users = query_for_active_users.filter(User.admin == admin)
        query_for_on_hold_users = query_for_on_hold_users.filter(User.admin == admin)

    query_for_on_hold_users.update(
        {User.status: UserStatus.on_hold, User.last_status_change: datetime.utcnow()}, synchronize_session=False)
    query_for_active_users.update(
        {User.status: UserStatus.active, User.last_status_change: datetime.utcnow()}, synchronize_session=False)

    db.commit()


def autodelete_expired_users(db: Session,
                             include_limited_users: bool = False) -> List[User]:
    """
    Deletes expired (optionally also limited) users whose auto-delete time has passed.

    Args:
        db (Session): Database session
        include_limited_users (bool, optional): Whether to delete limited users as well.
            Defaults to False.

    Returns:
        list[User]: List of deleted users.
    """
    target_status = (
        [UserStatus.expired] if not include_limited_users
        else [UserStatus.expired, UserStatus.limited]
    )

    auto_delete = coalesce(User.auto_delete_in_days, USERS_AUTODELETE_DAYS)

    query = db.query(
        User, auto_delete,  # Use global auto-delete days as fallback
    ).filter(
        auto_delete >= 0,  # Negative values prevent auto-deletion
        User.status.in_(target_status),
    ).options(joinedload(User.admin))

    # Known limitation (documented, not a pending task): the time filter is
    # applied in Python rather than in SQL. The job batches a bounded
    # candidate set, so the post-filter is correct and cheap; pushing the
    # comparison into SQL is deferred because sqlite/MySQL/PostgreSQL
    # disagree on datetime arithmetic — a wrong cross-dialect port would
    # silently delete users at the wrong time.
    expired_users = []
    for (user, auto_delete) in query:
        # §2 L8: last_status_change is nullable (imported/migrated
        # rows) — one NULL used to raise TypeError and kill the whole
        # auto-delete job for every user, every run. Fall back to
        # created_at; a row with neither is skipped, never fatal.
        since = user.last_status_change or user.created_at
        if since is None:
            continue
        if since + timedelta(days=auto_delete) <= datetime.utcnow():
            expired_users.append(user)

    if expired_users:
        remove_users(db, expired_users)

    return expired_users


def get_all_users_usages(
        db: Session, admin: Admin, start: datetime, end: datetime
) -> List[UserUsageResponse]:
    """
    Retrieves usage data for all users associated with an admin within a specified time range.

    This function calculates the total traffic used by users across different nodes,
    including a "Master" node that represents the main core.

    Args:
        db (Session): Database session for querying.
        admin (Admin): The admin user for which to retrieve user usage data.
        start (datetime): The start date and time of the period to consider.
        end (datetime): The end date and time of the period to consider.

    Returns:
        List[UserUsageResponse]: A list of UserUsageResponse objects, each representing
        the usage data for a specific node or the main core.
    """
    usages = {0: UserUsageResponse(  # Main Core
        node_id=None,
        node_name="Master",
        used_traffic=0
    )}

    for node in db.query(Node).all():
        usages[node.id] = UserUsageResponse(
            node_id=node.id,
            node_name=node.name,
            used_traffic=0
        )

    # Accounting read: a soft-deleted user's historical node usage still
    # belongs to the owner's totals until the row is purged.
    admin_users = set(user.id for user in get_users(
        db=db, admins=admin, include_deleted=True))

    cond = and_(
        NodeUserUsage.created_at >= start,
        NodeUserUsage.created_at <= end,
        NodeUserUsage.user_id.in_(admin_users)
    )

    for v in db.query(NodeUserUsage).filter(cond):
        try:
            usages[v.node_id or 0].used_traffic += v.used_traffic
        except KeyError:
            pass

    return list(usages.values())


def update_user_status(db: Session, dbuser: User, status: UserStatus) -> User:
    """
    Updates a user's status and records the time of change.

    Args:
        db (Session): Database session.
        dbuser (User): The user to update.
        status (UserStatus): The new status.

    Returns:
        User: The updated user object.
    """
    dbuser.status = status
    dbuser.last_status_change = datetime.utcnow()
    db.commit()
    db.refresh(dbuser)
    return dbuser


def set_owner(db: Session, dbuser: User, admin: Admin) -> User:
    """
    Sets the owner (admin) of a user.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose owner is to be set.
        admin (Admin): The admin to set as owner.

    Returns:
        User: The updated user object.
    """
    dbuser.admin = admin
    db.commit()
    db.refresh(dbuser)
    return dbuser


def start_user_expire(db: Session, dbuser: User) -> User:
    """
    Starts the expiration timer for a user.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose expiration timer is to be started.

    Returns:
        User: The updated user object.
    """
    # §2 M10: true epoch — utcnow().timestamp() would read the naive
    # wall time as local time and shift the start by the TZ offset.
    expire = int(datetime.now(timezone.utc).timestamp()) + dbuser.on_hold_expire_duration
    dbuser.expire = expire
    dbuser.on_hold_expire_duration = None
    dbuser.on_hold_timeout = None
    db.commit()
    db.refresh(dbuser)
    return dbuser


def get_system_usage(db: Session) -> System:
    """
    Retrieves system usage information.

    Args:
        db (Session): Database session.

    Returns:
        System: System usage information.
    """
    return db.query(System).first()


def get_jwt_secret_key(db: Session) -> str | None:
    """
    Retrieves the JWT secret key.

    Args:
        db (Session): Database session.

    Returns:
        str | None: JWT secret key, or ``None`` when the row has not been
        seeded yet (the ``init_jwt_table`` migration inserts it). Returning
        ``None`` instead of dereferencing it lets the caller explain what to
        do, instead of dying on an 'NoneType has no attribute' traceback.
    """
    row = db.query(JWT).first()
    return None if row is None else row.secret_key


def get_tls_certificate(db: Session) -> TLS:
    """
    Retrieves the TLS certificate.

    Args:
        db (Session): Database session.

    Returns:
        TLS: TLS certificate information.
    """
    return db.query(TLS).first()


def get_admin(db: Session, username: str) -> Admin:
    """
    Retrieves an admin by username.

    Args:
        db (Session): Database session.
        username (str): The username of the admin.

    Returns:
        Admin: The admin object.
    """
    return db.query(Admin).filter(Admin.username == username).first()


def _dump_perms(v) -> str | None:
    import json as _json
    return _json.dumps(v) if v is not None else None


def create_admin(db: Session, admin: AdminCreate) -> Admin:
    """
    Creates a new admin in the database.

    Args:
        db (Session): Database session.
        admin (AdminCreate): The admin creation data.

    Returns:
        Admin: The created admin object.
    """
    dbadmin = Admin(
        username=admin.username,
        hashed_password=admin.hashed_password,
        is_sudo=admin.is_sudo,
        permissions=_dump_perms(getattr(admin, "permissions", None)),
        telegram_id=admin.telegram_id if admin.telegram_id else None,
        discord_webhook=admin.discord_webhook if admin.discord_webhook else None,
        max_users=(admin.max_users or None),
        expire_at=admin.expire_at,
        traffic_alloc_limit=(admin.traffic_alloc_limit or None),
        traffic_consume_limit=(admin.traffic_consume_limit or None),
        allowed_template_ids=_dump_template_ids(
            getattr(admin, "allowed_template_ids", None)),
        max_user_duration_days=(
            int(admin.max_user_duration_days)
            if getattr(admin, "max_user_duration_days", None) else None),
        clamp_user_expiry=getattr(admin, "clamp_user_expiry", None),
        use_service_limits=bool(getattr(admin, "use_service_limits", False)),
    )
    db.add(dbadmin)
    db.commit()
    db.refresh(dbadmin)
    _sync_admin_service_limits(dbadmin, admin)
    return dbadmin


def _apply_governance_fields(dbadmin: Admin, modified_admin) -> None:
    """Apply the governance fields with explicit-presence semantics:
    field absent from the payload -> keep; present-but-falsy -> clear;
    positive value -> set."""
    fields_set = getattr(modified_admin, "model_fields_set", set()) or set()
    for field, column in (
        ("max_users", "max_users"),
        ("expire_at", "expire_at"),
        ("traffic_alloc_limit", "traffic_alloc_limit"),
        ("traffic_consume_limit", "traffic_consume_limit"),
        ("max_user_duration_days", "max_user_duration_days"),
    ):
        if field not in fields_set:
            continue
        value = getattr(modified_admin, field, None)
        if column == "expire_at":
            setattr(dbadmin, column, value or None)
        else:
            setattr(dbadmin, column, (int(value) if value and value > 0 else None))
    # f-reseller-policy-1: list/bool policy fields — present = replace.
    if "allowed_template_ids" in fields_set:
        dbadmin.allowed_template_ids = _dump_template_ids(
            getattr(modified_admin, "allowed_template_ids", None))
    if "clamp_user_expiry" in fields_set:
        dbadmin.clamp_user_expiry = (
            bool(modified_admin.clamp_user_expiry)
            if modified_admin.clamp_user_expiry is not None else None)
    # Rebecca Services (§1.3): the per-service-limits gate — present =
    # replace (the column is NOT NULL; there is no "cleared" state).
    if "use_service_limits" in fields_set:
        dbadmin.use_service_limits = bool(
            getattr(modified_admin, "use_service_limits", False))


def _attach_service_limits(dbadmin: Admin) -> None:
    """Populate the transient ``service_limits`` response attribute from
    the platform store (no-op when the platform layer is disabled)."""
    from app.platform import services as _services

    sf = _services.platform_session_factory()
    if sf is None:
        return
    links = []
    for service_id in _services.admin_service_ids(sf, dbadmin.id):
        link = _services.get_link(sf, dbadmin.id, service_id)
        if link is not None:
            links.append(link)
    dbadmin.service_limits = links


def _sync_admin_service_limits(dbadmin: Admin, modified_admin) -> None:
    """``syncAdminServiceLimits`` (§1.7): diff-sync the payload's
    ``service_limits`` rows into platform links. UPSERTS ONLY — links
    are removed exclusively by the service-side ``admin_ids`` re-sync
    (endpoint #4), so the two edit directions can never delete each
    other's rows. Runs AFTER the legacy admin row commits (O-1); a
    platform failure raises (the admin save answers 500) and upserts
    are idempotent, so a retry converges."""
    fields_set = getattr(modified_admin, "model_fields_set", set()) or set()
    if "service_limits" not in fields_set:
        _attach_service_limits(dbadmin)
        return
    rows = getattr(modified_admin, "service_limits", None) or []
    if not rows:
        _attach_service_limits(dbadmin)
        return
    from app.platform import services as _services

    sf = _services.platform_session_factory()
    if sf is None:
        raise _services.ServiceError(
            503, "Zagros platform runtime is not initialized; "
                 "service limits cannot be saved")
    runtime = _services.platform_runtime()
    touched: list[int] = []
    for row in rows:
        data = row.model_dump() if hasattr(row, "model_dump") else dict(row)
        provided = getattr(row, "model_fields_set", None)
        if provided is None:
            provided = {k for k, v in data.items() if v is not None}
        service_id = data["service_id"]
        if _services.get_service(sf, service_id) is None:
            raise _services.ServiceError(
                400, f"service {service_id} does not exist")
        # Only fields the caller actually provided are applied (explicit
        # nulls on the nullable limit fields mean "clear", exactly like
        # endpoint #7); counters are read-only and never sync back.
        fields = {k: data[k] for k in provided
                  if k != "service_id" and k not in (
                      "used_traffic", "lifetime_used_traffic",
                      "created_traffic", "deleted_users_usage")}
        validated = _services.validate_link_fields(
            fields, target_admin=dbadmin)
        _services.upsert_link(sf, dbadmin.id, service_id, validated)
        touched.append(service_id)
    _attach_service_limits(dbadmin)
    # Limits writes are a §1.4 reconcile trigger (b).
    if runtime is not None:
        from app.utils import job_loop

        for service_id in touched:
            job_loop.run(_services.reconcile_service_link(
                runtime, dbadmin.id, service_id))


def bump_admin_token_epoch(db: Session, dbadmin: Admin) -> Admin:
    """Revoke every outstanding token of a DB admin (§1 M8): the epoch
    embedded at issuance no longer matches, so get_admin rejects them
    all — no password change required."""
    dbadmin.token_epoch = int(getattr(dbadmin, "token_epoch", 0) or 0) + 1
    db.commit()
    db.refresh(dbadmin)
    return dbadmin


def update_admin(db: Session, dbadmin: Admin, modified_admin: AdminModify) -> Admin:
    """
    Updates an admin's details.

    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be updated.
        modified_admin (AdminModify): The modified admin data.

    Returns:
        Admin: The updated admin object.
    """
    # f-panel-5: is_sudo is a REQUIRED bool on AdminModify — honoring only
    # truthy values made sudo a one-way door (no demotion was ever stored).
    dbadmin.is_sudo = modified_admin.is_sudo
    if "permissions" in modified_admin.model_fields_set:
        dbadmin.permissions = _dump_perms(modified_admin.permissions)
    if modified_admin.password is not None and dbadmin.hashed_password != modified_admin.hashed_password:
        dbadmin.hashed_password = modified_admin.hashed_password
        dbadmin.password_reset_at = datetime.utcnow()
    if modified_admin.telegram_id:
        dbadmin.telegram_id = modified_admin.telegram_id
    if modified_admin.discord_webhook:
        dbadmin.discord_webhook = modified_admin.discord_webhook
    _apply_governance_fields(dbadmin, modified_admin)

    db.commit()
    db.refresh(dbadmin)
    _sync_admin_service_limits(dbadmin, modified_admin)
    return dbadmin


def partial_update_admin(db: Session, dbadmin: Admin, modified_admin: AdminPartialModify) -> Admin:
    """
    Partially updates an admin's details.

    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be updated.
        modified_admin (AdminPartialModify): The modified admin data.

    Returns:
        Admin: The updated admin object.
    """
    if modified_admin.is_sudo is not None:
        dbadmin.is_sudo = modified_admin.is_sudo
    if modified_admin.password is not None and dbadmin.hashed_password != modified_admin.hashed_password:
        dbadmin.hashed_password = modified_admin.hashed_password
        dbadmin.password_reset_at = datetime.utcnow()
    if modified_admin.telegram_id is not None:
        dbadmin.telegram_id = modified_admin.telegram_id
    if modified_admin.discord_webhook is not None:
        dbadmin.discord_webhook = modified_admin.discord_webhook
    _apply_governance_fields(dbadmin, modified_admin)

    db.commit()
    db.refresh(dbadmin)
    _sync_admin_service_limits(dbadmin, modified_admin)
    return dbadmin


def remove_admin(db: Session, dbadmin: Admin) -> Admin:
    """
    Removes an admin from the database.

    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be removed.

    Returns:
        Admin: The removed admin object.
    """
    db.delete(dbadmin)
    db.commit()
    return dbadmin


def get_admin_by_id(db: Session, id: int) -> Admin:
    """
    Retrieves an admin by their ID.

    Args:
        db (Session): Database session.
        id (int): The ID of the admin.

    Returns:
        Admin: The admin object.
    """
    return db.query(Admin).filter(Admin.id == id).first()


def get_admin_by_telegram_id(db: Session, telegram_id: int) -> Admin:
    """
    Retrieves an admin by their Telegram ID.

    Args:
        db (Session): Database session.
        telegram_id (int): The Telegram ID of the admin.

    Returns:
        Admin: The admin object.
    """
    return db.query(Admin).filter(Admin.telegram_id == telegram_id).first()


def get_admins(db: Session,
               offset: Optional[int] = None,
               limit: Optional[int] = None,
               username: Optional[str] = None) -> List[Admin]:
    """
    Retrieves a list of admins with optional filters and pagination.

    Args:
        db (Session): Database session.
        offset (Optional[int]): The number of records to skip (for pagination).
        limit (Optional[int]): The maximum number of records to return.
        username (Optional[str]): The username to filter by.

    Returns:
        List[Admin]: A list of admin objects.
    """
    query = db.query(Admin)
    if username:
        query = query.filter(Admin.username.ilike(f'%{username}%'))
    if offset:
        query = query.offset(offset)
    if limit:
        query = query.limit(limit)
    admins = query.all()
    # Attach governance aggregates as plain attributes — the pydantic
    # response model (from_attributes) picks them up for the dashboard.
    for dbadmin in admins:
        counts = db.query(
            func.count(User.id),
            func.coalesce(func.sum(User.data_limit), 0),
            func.coalesce(func.sum(User.used_traffic), 0),
        ).filter(User.admin_id == dbadmin.id).one()
        past = db.query(func.coalesce(func.sum(UserUsageResetLogs.used_traffic_at_reset), 0)) \
            .join(User, User.id == UserUsageResetLogs.user_id) \
            .filter(User.admin_id == dbadmin.id).scalar()
        dbadmin.users_count = int(counts[0] or 0)
        dbadmin.users_allocated_traffic = int(counts[1] or 0)
        dbadmin.users_lifetime_usage = int(counts[2] or 0) + int(past or 0)
        _attach_service_limits(dbadmin)
    return admins


def reset_admin_usage(db: Session, dbadmin: Admin) -> int:
    """
    Retrieves an admin's usage by their username.
    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be updated.
    Returns:
        Admin: The updated admin.
    """
    if (dbadmin.users_usage == 0):
        return dbadmin

    usage_log = AdminUsageLogs(
        admin=dbadmin,
        used_traffic_at_reset=dbadmin.users_usage
    )
    db.add(usage_log)
    dbadmin.users_usage = 0

    db.commit()
    db.refresh(dbadmin)
    return dbadmin


def create_user_template(db: Session, user_template: UserTemplateCreate) -> UserTemplate:
    """
    Creates a new user template in the database.

    Args:
        db (Session): Database session.
        user_template (UserTemplateCreate): The user template creation data.

    Returns:
        UserTemplate: The created user template object.
    """
    inbound_tags: List[str] = []
    for _, i in user_template.inbounds.items():
        inbound_tags.extend(i)
    # f-tplsel-1: the operator's selection is stored VERBATIM (protocol →
    # tags, [] = wildcard) — the association rows below stay best-effort for
    # older readers, but querying them against the live xray registry on
    # every read zeroed templates on panels whose xray core was not running.
    from app.models.user_template import _normalize_inbounds

    dbuser_template = UserTemplate(
        name=user_template.name,
        data_limit=user_template.data_limit,
        expire_duration=user_template.expire_duration,
        username_prefix=user_template.username_prefix,
        username_suffix=user_template.username_suffix,
        core_access=user_template.core_access,
        inbounds_json=_normalize_inbounds(user_template.inbounds),
        inbounds=db.query(ProxyInbound).filter(ProxyInbound.tag.in_(inbound_tags)).all()
    )
    db.add(dbuser_template)
    db.commit()
    db.refresh(dbuser_template)
    return dbuser_template


def update_user_template(
        db: Session, dbuser_template: UserTemplate, modified_user_template: UserTemplateModify) -> UserTemplate:
    """
    Updates a user template's details.

    Args:
        db (Session): Database session.
        dbuser_template (UserTemplate): The user template object to be updated.
        modified_user_template (UserTemplateModify): The modified user template data.

    Returns:
        UserTemplate: The updated user template object.
    """
    if modified_user_template.name is not None:
        dbuser_template.name = modified_user_template.name
    if modified_user_template.data_limit is not None:
        dbuser_template.data_limit = modified_user_template.data_limit
    if modified_user_template.expire_duration is not None:
        dbuser_template.expire_duration = modified_user_template.expire_duration
    if modified_user_template.username_prefix is not None:
        dbuser_template.username_prefix = modified_user_template.username_prefix
    if modified_user_template.username_suffix is not None:
        dbuser_template.username_suffix = modified_user_template.username_suffix
    if modified_user_template.core_access is not None:
        dbuser_template.core_access = modified_user_template.core_access or None

    # f-tplsel-1: ALWAYS overwrite the verbatim selection — an empty dict is
    # the "all xray inbounds" wildcard and must replace a previous concrete
    # selection (the old `if modified_user_template.inbounds:` guard made
    # the wildcard unpersistable and kept stale tags alive).
    from app.models.user_template import _normalize_inbounds

    dbuser_template.inbounds_json = _normalize_inbounds(
        modified_user_template.inbounds)

    if modified_user_template.inbounds:
        inbound_tags: List[str] = []
        for _, i in modified_user_template.inbounds.items():
            inbound_tags.extend(i)
        dbuser_template.inbounds = db.query(ProxyInbound).filter(ProxyInbound.tag.in_(inbound_tags)).all()
    else:
        dbuser_template.inbounds = []

    db.commit()
    db.refresh(dbuser_template)
    return dbuser_template


def remove_user_template(db: Session, dbuser_template: UserTemplate):
    """
    Removes a user template from the database.

    Args:
        db (Session): Database session.
        dbuser_template (UserTemplate): The user template object to be removed.
    """
    db.delete(dbuser_template)
    db.commit()


def get_user_template(db: Session, user_template_id: int) -> UserTemplate:
    """
    Retrieves a user template by its ID.

    Args:
        db (Session): Database session.
        user_template_id (int): The ID of the user template.

    Returns:
        UserTemplate: The user template object.
    """
    return db.query(UserTemplate).filter(UserTemplate.id == user_template_id).first()


def get_user_templates(
        db: Session, offset: Union[int, None] = None, limit: Union[int, None] = None) -> List[UserTemplate]:
    """
    Retrieves a list of user templates with optional pagination.

    Args:
        db (Session): Database session.
        offset (Union[int, None]): The number of records to skip (for pagination).
        limit (Union[int, None]): The maximum number of records to return.

    Returns:
        List[UserTemplate]: A list of user template objects.
    """
    dbuser_templates = db.query(UserTemplate)
    if offset:
        dbuser_templates = dbuser_templates.offset(offset)
    if limit:
        dbuser_templates = dbuser_templates.limit(limit)

    return dbuser_templates.all()


def create_notification_reminder(
        db: Session, reminder_type: ReminderType, expires_at: datetime, user_id: int, threshold: Optional[int] = None) -> NotificationReminder:
    """
    Creates a new notification reminder.

    Args:
        db (Session): The database session.
        reminder_type (ReminderType): The type of reminder.
        expires_at (datetime): The expiration time of the reminder.
        user_id (int): The ID of the user associated with the reminder.
        threshold (Optional[int]): The threshold value to check for (e.g., days left or usage percent).

    Returns:
        NotificationReminder: The newly created NotificationReminder object.
    """
    reminder = NotificationReminder(type=reminder_type, expires_at=expires_at, user_id=user_id)
    if threshold is not None:
        reminder.threshold = threshold
    db.add(reminder)
    db.commit()
    db.refresh(reminder)
    return reminder


def get_notification_reminder(
        db: Session, user_id: int, reminder_type: ReminderType, threshold: Optional[int] = None
) -> Union[NotificationReminder, None]:
    """
    Retrieves a notification reminder for a user.

    Args:
        db (Session): The database session.
        user_id (int): The ID of the user.
        reminder_type (ReminderType): The type of reminder to retrieve.
        threshold (Optional[int]): The threshold value to check for (e.g., days left or usage percent).

    Returns:
        Union[NotificationReminder, None]: The NotificationReminder object if found and not expired, None otherwise.
    """
    query = db.query(NotificationReminder).filter(
        NotificationReminder.user_id == user_id,
        NotificationReminder.type == reminder_type
    )

    # If a threshold is provided, filter for reminders with this threshold
    if threshold is not None:
        query = query.filter(NotificationReminder.threshold == threshold)

    reminder = query.first()

    if reminder is None:
        return None

    # Check if the reminder has expired
    if reminder.expires_at and reminder.expires_at < datetime.utcnow():
        db.delete(reminder)
        db.commit()
        return None

    return reminder


def delete_notification_reminder_by_type(
        db: Session, user_id: int, reminder_type: ReminderType, threshold: Optional[int] = None
) -> None:
    """
    Deletes a notification reminder for a user based on the reminder type and optional threshold.

    Args:
        db (Session): The database session.
        user_id (int): The ID of the user.
        reminder_type (ReminderType): The type of reminder to delete.
        threshold (Optional[int]): The threshold to delete (e.g., days left or usage percent). If not provided, deletes all reminders of that type.
    """
    stmt = delete(NotificationReminder).where(
        NotificationReminder.user_id == user_id,
        NotificationReminder.type == reminder_type
    )

    # If a threshold is provided, include it in the filter
    if threshold is not None:
        stmt = stmt.where(NotificationReminder.threshold == threshold)

    db.execute(stmt)
    db.commit()


def delete_notification_reminder(db: Session, dbreminder: NotificationReminder) -> None:
    """
    Deletes a specific notification reminder.

    Args:
        db (Session): The database session.
        dbreminder (NotificationReminder): The NotificationReminder object to delete.
    """
    db.delete(dbreminder)
    db.commit()
    return


def count_online_users(db: Session, within_seconds: int = ONLINE_WINDOW_SECONDS):
    """Users whose ``online_at`` falls inside the presence window.

    The window is SECONDS, not hours, and defaults to the same window the rest
    of the panel uses (platform totals and the multi-core presence
    endpoint). A 24h window answered "who connected today", which the
    Overview then displayed under the label "Online now".
    """
    cutoff = datetime.utcnow() - timedelta(seconds=within_seconds)
    query = db.query(func.count(User.id)).filter(User.online_at.isnot(
        None), User.online_at >= cutoff)
    return query.scalar()
