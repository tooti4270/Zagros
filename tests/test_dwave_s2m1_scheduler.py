"""Bug hunt §2 M1: the scheduler-wide default was max_instances=20
(APScheduler's own default is 1) and the notification/reset
registrations didn't override it — a slow webhook let up to 20
send_notifications instances drain the shared queue concurrently and
deliver the same notification twice. The default returns to 1 and
the three registrations pin coalesce + max_instances explicitly.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_scheduler_default_max_instances_is_one():
    import app

    scheduler = app._ensure_scheduler()
    assert scheduler._job_defaults.get("max_instances") == 1


def test_named_registrations_pin_single_instance():
    send = (ROOT / "app/jobs/send_notifications.py").read_text()
    assert 'scheduler.add_job(send_notifications, "interval",\n                      seconds=JOB_SEND_NOTIFICATIONS_INTERVAL,\n                      replace_existing=True, coalesce=True, max_instances=1)' in send
    assert 'scheduler.add_job(delete_expired_reminders, "interval", hours=2, start_date=dt.utcnow() + td(minutes=1), coalesce=True, max_instances=1)' in send
    reset = (ROOT / "app/jobs/reset_user_data_usage.py").read_text()
    assert "coalesce=True, hours=1, max_instances=1" in reset
