import logging
import time
from collections import deque
from datetime import datetime as dt
from enum import Enum
from typing import Type

from pydantic import BaseModel, Field

from config import WEBHOOK_ADDRESS
from app.models.admin import Admin
from app.models.user import UserResponse

logger = logging.getLogger(__name__)

# Bug hunt §4 H4: the queue was an unbounded deque — while the webhook
# job was stuck on a dead receiver, notify() kept appending until the
# process ran out of memory. Bound it; when full, the oldest pending
# notification is dropped and counted (and logged) instead of the
# process dying silently later.
QUEUE_MAXLEN = 10_000
queue = deque(maxlen=QUEUE_MAXLEN)
dropped_notifications = 0


class Notification(BaseModel):
    class Type(str, Enum):
        user_created = "user_created"
        user_updated = "user_updated"
        user_deleted = "user_deleted"
        user_limited = "user_limited"
        user_expired = "user_expired"
        user_enabled = "user_enabled"
        user_disabled = "user_disabled"
        data_usage_reset = "data_usage_reset"
        data_reset_by_next = "data_reset_by_next"
        subscription_revoked = "subscription_revoked"

        reached_usage_percent = "reached_usage_percent"
        reached_days_left = "reached_days_left"

    # §4 L1: default_factory=time.time — the old class-level
    # dt.utcnow().timestamp() was evaluated ONCE at import and, being
    # naive, interpreted in the host's LOCAL timezone, shifting every
    # notification's send/retry times on non-UTC hosts.
    enqueued_at: float = Field(default_factory=time.time)
    send_at: float = Field(default_factory=time.time)
    tries: int = 0


class UserNotification(Notification):
    username: str


class ReachedUsagePercent(UserNotification):
    action: Notification.Type = Notification.Type.reached_usage_percent
    user: UserResponse
    used_percent: float


class ReachedDaysLeft(UserNotification):
    action: Notification.Type = Notification.Type.reached_days_left
    user: UserResponse
    days_left: int


class UserCreated(UserNotification):
    action: Notification.Type = Notification.Type.user_created
    by: Admin
    user: UserResponse


class UserUpdated(UserNotification):
    action: Notification.Type = Notification.Type.user_updated
    by: Admin
    user: UserResponse


class UserDeleted(UserNotification):
    action: Notification.Type = Notification.Type.user_deleted
    by: Admin


class UserLimited(UserNotification):
    action: Notification.Type = Notification.Type.user_limited
    user: UserResponse


class UserExpired(UserNotification):
    action: Notification.Type = Notification.Type.user_expired
    user: UserResponse


class UserEnabled(UserNotification):
    action: Notification.Type = Notification.Type.user_enabled
    by: Admin | None = None
    user: UserResponse


class UserDisabled(UserNotification):
    action: Notification.Type = Notification.Type.user_disabled
    by: Admin
    user: UserResponse
    reason: str | None = None


class UserDataUsageReset(UserNotification):
    action: Notification.Type = Notification.Type.data_usage_reset
    by: Admin
    user: UserResponse


class UserDataResetByNext(UserNotification):
    action: Notification.Type = Notification.Type.data_usage_reset
    user: UserResponse


class UserSubscriptionRevoked(UserNotification):
    action: Notification.Type = Notification.Type.subscription_revoked
    by: Admin
    user: UserResponse


def notify(message: Type[Notification]) -> None:
    global dropped_notifications
    if WEBHOOK_ADDRESS:
        if len(queue) >= QUEUE_MAXLEN:
            dropped_notifications += 1
            logger.warning(
                "Notification queue full (%d); dropping oldest notification "
                "(%d dropped so far)", QUEUE_MAXLEN, dropped_notifications)
        queue.append(message)
