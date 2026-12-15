import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime as dt
from typing import Optional

from app import telegram
from app.db import Session, create_notification_reminder
from app.db.models import UserStatus
from app.models.admin import Admin
from app.models.user import ReminderType, UserResponse
from app.utils.notification import (Notification, ReachedDaysLeft,
                                    ReachedUsagePercent, UserCreated, UserDataResetByNext,
                                    UserDataUsageReset, UserDeleted,
                                    UserDisabled, UserEnabled, UserExpired,
                                    UserLimited, UserSubscriptionRevoked,
                                    UserUpdated, notify)
from app import discord

from config import (
    NOTIFY_STATUS_CHANGE,
    NOTIFY_USER_CREATED,
    NOTIFY_USER_UPDATED,
    NOTIFY_USER_DELETED,
    NOTIFY_USER_DATA_USED_RESET,
    NOTIFY_USER_SUB_REVOKED,
    NOTIFY_IF_DATA_USAGE_PERCENT_REACHED,
    NOTIFY_IF_DAYS_LEFT_REACHED,
    NOTIFY_LOGIN
)

logger = logging.getLogger(__name__)

# Bug hunt §4 H5: report delivery (Telegram/Discord HTTP calls) used to
# run synchronously inside API requests, so a slow webhook stalled user
# CRUD for the full network timeout, and every failure was swallowed by
# `except Exception: pass` — invisible forever. Delivery now runs on a
# small bounded worker pool (off the request path) and failures are
# logged with their traceback.
_report_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="report-delivery")


def _dispatch(fn, *args, **kwargs) -> None:
    """Fire-and-forget a report call on the delivery pool; log failures."""

    def _run():
        try:
            fn(*args, **kwargs)
        except Exception:
            logger.exception("Report delivery failed in %s", getattr(fn, "__name__", fn))

    _report_executor.submit(_run)


def status_change(
        username: str, status: UserStatus, user: UserResponse, user_admin: Admin = None, by: Admin = None) -> None:
    if NOTIFY_STATUS_CHANGE:
        _dispatch(telegram.report_status_change, username, status, user_admin)
        if status == UserStatus.limited:
            notify(UserLimited(username=username, action=Notification.Type.user_limited, user=user))
        elif status == UserStatus.expired:
            notify(UserExpired(username=username, action=Notification.Type.user_expired, user=user))
        elif status == UserStatus.disabled:
            notify(UserDisabled(username=username, action=Notification.Type.user_disabled, user=user, by=by))
        elif status == UserStatus.active:
            notify(UserEnabled(username=username, action=Notification.Type.user_enabled, user=user, by=by))
        _dispatch(discord.report_status_change, username, status, user_admin)


def user_created(user: UserResponse, user_id: int, by: Admin, user_admin: Admin = None) -> None:
    if NOTIFY_USER_CREATED:
        _dispatch(telegram.report_new_user,
            user_id=user_id,
            username=user.username,
            by=by.username,
            expire_date=user.expire,
            data_limit=user.data_limit,
            proxies=user.proxies,
            has_next_plan=user.next_plan is not None,
            data_limit_reset_strategy=user.data_limit_reset_strategy,
            admin=user_admin
        )
        notify(UserCreated(username=user.username, action=Notification.Type.user_created, by=by, user=user))
        _dispatch(discord.report_new_user,
            username=user.username,
            by=by.username,
            expire_date=user.expire,
            data_limit=user.data_limit,
            proxies=user.proxies,
            has_next_plan=user.next_plan is not None,
            data_limit_reset_strategy=user.data_limit_reset_strategy,
            admin=user_admin
        )


def user_updated(user: UserResponse, by: Admin, user_admin: Admin = None) -> None:
    if NOTIFY_USER_UPDATED:
        _dispatch(telegram.report_user_modification,
            username=user.username,
            expire_date=user.expire,
            data_limit=user.data_limit,
            proxies=user.proxies,
            by=by.username,
            has_next_plan=user.next_plan is not None,
            data_limit_reset_strategy=user.data_limit_reset_strategy,
            admin=user_admin
        )
        notify(UserUpdated(username=user.username, action=Notification.Type.user_updated, by=by, user=user))
        _dispatch(discord.report_user_modification,
            username=user.username,
            expire_date=user.expire,
            data_limit=user.data_limit,
            proxies=user.proxies,
            by=by.username,
            has_next_plan=user.next_plan is not None,
            data_limit_reset_strategy=user.data_limit_reset_strategy,
            admin=user_admin
        )


def user_deleted(username: str, by: Admin, user_admin: Admin = None) -> None:
    if NOTIFY_USER_DELETED:
        _dispatch(telegram.report_user_deletion, username=username, by=by.username, admin=user_admin)
        notify(UserDeleted(username=username, action=Notification.Type.user_deleted, by=by))
        _dispatch(discord.report_user_deletion, username=username, by=by.username, admin=user_admin)


def user_data_usage_reset(user: UserResponse, by: Admin, user_admin: Admin = None) -> None:
    if NOTIFY_USER_DATA_USED_RESET:
        _dispatch(telegram.report_user_usage_reset,
            username=user.username,
            by=by.username,
            admin=user_admin
        )
        notify(UserDataUsageReset(username=user.username, action=Notification.Type.data_usage_reset, by=by, user=user))
        _dispatch(discord.report_user_usage_reset,
            username=user.username,
            by=by.username,
            admin=user_admin
        )


def user_data_reset_by_next(user: UserResponse, user_admin: Admin = None) -> None:
    if NOTIFY_USER_DATA_USED_RESET:
        _dispatch(telegram.report_user_data_reset_by_next,
            user=user,
            admin=user_admin
        )
        notify(UserDataResetByNext(username=user.username, action=Notification.Type.data_reset_by_next, user=user))
        _dispatch(discord.report_user_data_reset_by_next,
            user=user,
            admin=user_admin
        )


def user_subscription_revoked(user: UserResponse, by: Admin, user_admin: Admin = None) -> None:
    if NOTIFY_USER_SUB_REVOKED:
        _dispatch(telegram.report_user_subscription_revoked,
            username=user.username,
            by=by.username,
            admin=user_admin
        )
        notify(UserSubscriptionRevoked(username=user.username,
               action=Notification.Type.subscription_revoked, by=by, user=user))
        _dispatch(discord.report_user_subscription_revoked,
            username=user.username,
            by=by.username,
            admin=user_admin
        )


def data_usage_percent_reached(
        db: Session, percent: float, user: UserResponse, user_id: int, expire: Optional[int] = None, threshold: Optional[int] = None) -> None:
    if NOTIFY_IF_DATA_USAGE_PERCENT_REACHED:
        notify(ReachedUsagePercent(username=user.username, user=user, used_percent=percent))
        create_notification_reminder(db, ReminderType.data_usage,
                                     expires_at=dt.utcfromtimestamp(expire) if expire else None, user_id=user_id, threshold=threshold)


def expire_days_reached(db: Session, days: int, user: UserResponse, user_id: int, expire: int, threshold=None) -> None:
    notify(ReachedDaysLeft(username=user.username, user=user, days_left=days))
    if NOTIFY_IF_DAYS_LEFT_REACHED:
        create_notification_reminder(
            db, ReminderType.expiration_date, expires_at=dt.utcfromtimestamp(expire),
            user_id=user_id, threshold=threshold)


def login(username: str, password: str, client_ip: str, success: bool) -> None:
    # Bug hunt §1 H4 / §4 H3: the attempted password must NEVER be forwarded
    # to third-party report channels (Telegram logger channel, Discord
    # webhook). A failed login used to pass the raw submitted password —
    # leaking near-miss real passwords outside the panel's control. Mask
    # unconditionally here so no caller can leak it, whatever it passes.
    password = "🔒"
    if NOTIFY_LOGIN:
        _dispatch(telegram.report_login,
            username=username,
            password=password,
            client_ip=client_ip,
            status="✅ Success" if success else "❌ Failed"
        )
        _dispatch(discord.report_login,
            username=username,
            password=password,
            client_ip=client_ip,
            status="✅ Success" if success else "❌ Failed"
        )
