import time
from datetime import datetime as dt
from datetime import timedelta as td
from typing import Any, Dict, List

from fastapi.encoders import jsonable_encoder
from requests import Session

from app import app, logger, scheduler
from app.db import GetDB
from app.db.models import NotificationReminder
from app.utils.notification import queue
from config import (JOB_SEND_NOTIFICATIONS_INTERVAL,
                    NUMBER_OF_RECURRENT_NOTIFICATIONS,
                    RECURRENT_NOTIFICATIONS_TIMEOUT, WEBHOOK_ADDRESS,
                    WEBHOOK_SECRET)

session = Session()

headers = {"x-webhook-secret": WEBHOOK_SECRET} if WEBHOOK_SECRET else None


def send(data: List[Dict[Any, Any]]) -> bool:
    """Send the notification to every webhook in WEBHOOK_ADDRESS.

    Bug hunt §4 H4: this used to return True when ANY single webhook
    succeeded, so the batch counted as delivered for the receivers that
    failed too and was never retried for them. Delivery now means ALL
    configured receivers accepted the batch; otherwise the caller
    re-queues it (at-least-once: healthy receivers may see a duplicate,
    which is the safe direction for notifications).

    Returns:
        bool: True only if every configured webhook accepted the batch
    """
    if not WEBHOOK_ADDRESS:
        return True
    results = [send_req(w_address=webhook, data=data) for webhook in WEBHOOK_ADDRESS]
    return all(results)


def send_req(w_address: str, data):
    try:
        logger.debug(f"Sending {len(data)} webhook updates to {w_address}")
        # §4 H4: an explicit timeout — a receiver that accepts TCP but
        # never responds must not hang the scheduler thread forever.
        r = session.post(w_address, json=data, headers=headers, timeout=(3, 10))
        if r.ok:
            return True
        logger.error(r)
    except Exception as err:
        logger.error(err)
    return False


def send_notifications():
    if not queue:
        return

    notifications_to_send = list()
    try:
        while (notification := queue.popleft()):
            if (notification.tries > NUMBER_OF_RECURRENT_NOTIFICATIONS):
                continue
            if notification.send_at > time.time():  # §4 L1: true epoch, not naive-utcnow-as-local
                queue.append(notification)  # add it to the queue again for the next check
                continue
            notifications_to_send.append(notification)
    except IndexError:  # if the queue is empty
        pass

    if not notifications_to_send:
        return
    if not send([jsonable_encoder(notif) for notif in notifications_to_send]):
        for notification in notifications_to_send:
            if (notification.tries + 1) > NUMBER_OF_RECURRENT_NOTIFICATIONS:
                continue
            notification.tries += 1
            notification.send_at = (  # schedule notification for n seconds later (§4 L1: epoch arithmetic)
                time.time() + RECURRENT_NOTIFICATIONS_TIMEOUT)
            queue.append(notification)


def delete_expired_reminders() -> None:
    with GetDB() as db:
        db.query(NotificationReminder).filter(NotificationReminder.expires_at < dt.utcnow()).delete()
        db.commit()


if WEBHOOK_ADDRESS:
    @app.on_event("shutdown")
    def app_shutdown():
        logger.info("Sending pending notifications before shutdown...")
        send_notifications()

    logger.info("Send webhook job started")
    scheduler.add_job(send_notifications, "interval",
                      seconds=JOB_SEND_NOTIFICATIONS_INTERVAL,
                      replace_existing=True, coalesce=True, max_instances=1)
    scheduler.add_job(delete_expired_reminders, "interval", hours=2, start_date=dt.utcnow() + td(minutes=1), coalesce=True, max_instances=1)
