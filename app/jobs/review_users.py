from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

from app import logger, scheduler, xray
from app.db import (GetDB, get_notification_reminder,
                    start_user_expire, update_user_status, reset_user_by_next)
from app.models.user import ReminderType, UserResponse, UserStatus
from app.utils import report
from app.utils.helpers import (calculate_expiration_days,
                               calculate_usage_percent)
from config import (JOB_REVIEW_USERS_INTERVAL, NOTIFY_DAYS_LEFT,
                    NOTIFY_REACHED_USAGE_PERCENT, WEBHOOK_ADDRESS)

if TYPE_CHECKING:
    from app.db.models import User


def _bridge_platform_status(user: "User") -> None:
    """Status changes inside jobs (expiry/limit/on-hold) must converge onto the
    platform projection too — otherwise a core account keeps working after the
    legacy user dies. Best-effort: a broken bridge never blocks the review."""
    from app.db import crud

    crud.bridge_platform_status(user)


def add_notification_reminders(db: Session, user: "User", now: datetime = None) -> None:
    # §2 L7: the default used to be datetime.utcnow() evaluated ONCE
    # at import — any caller omitting `now` would have used the
    # panel's boot time forever. (All current call sites pass it.)
    if now is None:
        now = datetime.utcnow()
    if user.data_limit:
        usage_percent = calculate_usage_percent(user.used_traffic, user.data_limit)

        for percent in sorted(NOTIFY_REACHED_USAGE_PERCENT, reverse=True):
            if usage_percent >= percent:
                if not get_notification_reminder(db, user.id, ReminderType.data_usage, threshold=percent):
                    report.data_usage_percent_reached(
                        db, usage_percent, UserResponse.model_validate(user),
                        user.id, user.expire, threshold=percent
                    )
                break

    if user.expire:
        expire_days = calculate_expiration_days(user.expire)

        for days_left in sorted(NOTIFY_DAYS_LEFT):
            if expire_days <= days_left:
                if not get_notification_reminder(db, user.id, ReminderType.expiration_date, threshold=days_left):
                    report.expire_days_reached(
                        db, expire_days, UserResponse.model_validate(user),
                        user.id, user.expire, threshold=days_left
                    )
                break


def reset_user_by_next_report(db: Session, user: "User"):
    user = reset_user_by_next(db, user)

    xray.operations.update_user(user)

    report.user_data_reset_by_next(user=UserResponse.model_validate(user), user_admin=user.admin)


def _active_candidates(db: Session, now_ts: float) -> list:
    """Active users the full review scan could possibly act on (P4).

    The old pass loaded EVERY active user every tick and evaluated two
    predicates per user in Python. A user can only change state — or fire
    a notification reminder — when one of these holds:

    * limited: ``data_limit`` set and ``used_traffic >= data_limit``;
    * expired: ``expire`` set and ``expire <= now``;
    * reminder: usage percent reached the lowest configured threshold
      (``used_traffic * 100 / data_limit >= min(NOTIFY_REACHED_USAGE_PERCENT)``),
      or expiry is within the largest configured ``NOTIFY_DAYS_LEFT``
      window (``calculate_expiration_days`` floors, hence the +1 day).

    The WHERE clause below is exactly that superset (with a 120 s clock
    margin on the expiry horizon); the per-user body of :func:`review`
    is unchanged, so outcomes are identical — the scan just stops
    materialising thousands of rows it would only ``continue`` past.
    """
    from sqlalchemy import and_, or_

    from app.db.models import User

    percents = [p for p in NOTIFY_REACHED_USAGE_PERCENT if p is not None]
    ratio = (min(min(percents), 100) / 100.0) if percents else 1.0
    days = max(NOTIFY_DAYS_LEFT) if NOTIFY_DAYS_LEFT else 0
    horizon = now_ts + (days + 1) * 86400 + 120
    return db.query(User).filter(
        User.status == UserStatus.active,
        or_(
            and_(User.data_limit.isnot(None), User.data_limit > 0,
                 User.used_traffic >= User.data_limit * ratio * (1 - 1e-9)),
            and_(User.expire.isnot(None), User.expire <= horizon),
        ),
    ).all()


def _on_hold_candidates(db: Session, now: datetime) -> list:
    """On-hold users the full scan could possibly activate this pass (P4).

    Mirrors the loop's two branches exactly: the hold timeout has passed
    (120 s margin), or the user was seen online at/after the hold's base
    time (``edit_at`` falling back to ``created_at``).
    """
    from datetime import timedelta

    from sqlalchemy import and_, func, or_

    from app.db.models import User

    return db.query(User).filter(
        User.status == UserStatus.on_hold,
        or_(
            and_(User.on_hold_timeout.isnot(None),
                 User.on_hold_timeout <= now + timedelta(seconds=120)),
            and_(User.online_at.isnot(None),
                 User.online_at >= func.coalesce(User.edit_at,
                                                 User.created_at)),
        ),
    ).all()


def review_admin_consumption(db: Session) -> None:
    """Alpha.7 governance: enforce every admin's traffic-consumption cap.

    Over the cap -> the admin's active users are suspended (flagged);
    back under (cap raised/removed) -> exactly those users revive.
    Core sync happens once at the end if anything changed.

    Perf (P4): only admins who can possibly change state are loaded —
    those with a consumption cap (enforcement may suspend or revive) and
    those owning a flagged user (a removed cap leaves flags to repair).
    ``enforce_admin_consumption`` is a no-op for everyone else.
    """
    from sqlalchemy import or_, select

    from app.db.models import Admin, User

    needs_core_sync = False
    flagged_admins = select(User.admin_id).where(
        User.admin_limit_disabled.is_(True))
    admins = db.query(Admin).filter(or_(
        Admin.traffic_consume_limit.isnot(None),
        Admin.id.in_(flagged_admins),
    )).all()
    from app.db import crud
    for dbadmin in admins:
        if dbadmin.traffic_consume_limit is None:
            # no cap: only repair dangling flags from a removed cap
            if not any(u.admin_limit_disabled for u in (dbadmin.users or [])):
                continue
        changed = crud.enforce_admin_consumption(db, dbadmin)
        needs_core_sync = needs_core_sync or bool(
            changed["suspended"] or changed["reactivated"])
        # §2 H3: the Xray restart below only reaches the legacy core —
        # every transitioned user must also converge onto the platform
        # projection, or they keep working on platform cores and nodes.
        for transitioned in [*changed["suspended"], *changed["reactivated"]]:
            _bridge_platform_status(transitioned)
        for username in [u.username for u in changed["suspended"]]:
            logger.info(f'User "{username}" suspended — admin '
                        f'"{dbadmin.username}" crossed the consumption cap')
        for username in [u.username for u in changed["reactivated"]]:
            logger.info(f'User "{username}" re-activated — admin '
                        f'"{dbadmin.username}" is back under the consumption cap')
    if needs_core_sync:
        startup_config = xray.config.include_db_users()
        xray.core.restart(startup_config)


def _head_plan(user):
    """The head next-plan rule (lowest position) or None (§2.6, C-1)."""
    plans = getattr(user, "next_plans", None) or []
    return plans[0] if plans else None


def _plan_fires(plan, limited: bool, expired: bool) -> bool:
    """Trigger selection for the head rule. ``trigger_on`` is the
    Rebecca field; the legacy ``fire_on_either`` flag maps onto it
    (False = fire only when BOTH conditions hold — the historical
    Zagros behaviour for pre-list rows, whose trigger_on defaults to
    'either' in storage but whose flag was written explicitly)."""
    trigger = getattr(plan, "trigger_on", None) or "either"
    if trigger == "either" and not getattr(plan, "fire_on_either", True):
        trigger = "both"
    if trigger == "data":
        return bool(limited)
    if trigger == "expire":
        return bool(expired)
    if trigger == "both":
        return bool(limited and expired)
    return bool(limited or expired)


def _plan_deferred(plan, user) -> bool:
    """``start_on_first_connect``: the rule waits until the user has
    been online or has used traffic (Clients spec §7)."""
    return bool(getattr(plan, "start_on_first_connect", False)
                and user.online_at is None and not user.used_traffic)


def _limited_expired_candidates(db: Session) -> list:
    """Limited/expired users for the reactivation + deferred-plan pass:
    rows whose conditions may have cleared, or whose deferred head plan
    may now fire because the user connected."""
    from app.db.models import User

    return db.query(User).filter(
        User.status.in_([UserStatus.limited, UserStatus.expired]),
    ).all()


def review():
    now = datetime.utcnow()
    # §2 M10: now_ts is compared against stored Unix epochs (user.expire)
    # — deriving it from the NAIVE utcnow() interprets the wall time as
    # LOCAL time and shifts every comparison by the host TZ offset.
    # `now` itself stays naive for the datetime-column comparisons.
    from datetime import timezone

    now_ts = datetime.now(timezone.utc).timestamp()
    with GetDB() as db:
        try:
            review_admin_consumption(db)
        except Exception as exc:  # noqa: BLE001 — never kill the review loop
            logger.error(f"admin consumption review failed: {exc}")
        for user in _active_candidates(db, now_ts):

            limited = user.data_limit and user.used_traffic >= user.data_limit
            expired = user.expire and user.expire <= now_ts

            # A matching next plan is applied BEFORE the limited/expired
            # transition (Clients spec §7) — head rule only (§2.6).
            head = _head_plan(user)
            if (limited or expired) and head is not None \
                    and _plan_fires(head, limited, expired) \
                    and not _plan_deferred(head, user):
                reset_user_by_next_report(db, user)
                continue

            if limited:
                status = UserStatus.limited
            elif expired:
                status = UserStatus.expired
            else:
                if WEBHOOK_ADDRESS:
                    add_notification_reminders(db, user, now)
                continue

            xray.operations.remove_user(user)
            update_user_status(db, user, status)

            report.status_change(username=user.username, status=status,
                                 user=UserResponse.model_validate(user), user_admin=user.admin)
            _bridge_platform_status(user)

            logger.info(f"User \"{user.username}\" status changed to {status}")

        # Reactivation + deferred plans (Clients spec §7): limited /
        # expired users are re-checked — a deferred head plan fires once
        # the user has connected; when neither condition holds any more
        # the user returns to active.
        for user in _limited_expired_candidates(db):
            limited = bool(user.data_limit
                           and user.used_traffic >= user.data_limit)
            expired = bool(user.expire and user.expire <= now_ts)
            head = _head_plan(user)
            if head is not None and not _plan_deferred(head, user) \
                    and _plan_fires(head, limited, expired):
                reset_user_by_next_report(db, user)
                continue
            if limited or expired:
                continue
            if getattr(user, "admin_limit_disabled", False) \
                    or getattr(user, "service_limit_disabled_at", None):
                continue  # a reconciler owns this user (§0.3 markers)
            update_user_status(db, user, UserStatus.active)
            xray.operations.add_user(user)
            report.status_change(username=user.username,
                                 status=UserStatus.active,
                                 user=UserResponse.model_validate(user),
                                 user_admin=user.admin)
            _bridge_platform_status(user)
            logger.info(f"User \"{user.username}\" reactivated")

        for user in _on_hold_candidates(db, now):

            if user.edit_at:
                base_time = datetime.timestamp(user.edit_at)
            else:
                base_time = datetime.timestamp(user.created_at)

            # Check if the user is online After or at 'base_time'
            if user.online_at and base_time <= datetime.timestamp(user.online_at):
                status = UserStatus.active

            elif user.on_hold_timeout and (datetime.timestamp(user.on_hold_timeout) <= (now_ts)):
                # If the user didn't connect within the timeout period, change status to "Active"
                status = UserStatus.active

            else:
                continue

            update_user_status(db, user, status)
            start_user_expire(db, user)

            report.status_change(username=user.username, status=status,
                                 user=UserResponse.model_validate(user), user_admin=user.admin)
            _bridge_platform_status(user)

            logger.info(f"User \"{user.username}\" status changed to {status}")


scheduler.add_job(review, 'interval',
                  seconds=JOB_REVIEW_USERS_INTERVAL,
                  coalesce=True, max_instances=1)
