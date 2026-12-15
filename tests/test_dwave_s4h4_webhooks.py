"""Bug hunt §4 H4: the outgoing webhook job posted with NO timeout (a
blackholed receiver hangs the scheduler thread forever) and send()
treated ANY single webhook's success as delivery for all of them, so
notifications were silently lost for the failing receivers. The
in-memory queue was also unbounded.
"""
import app.jobs.send_notifications as sn
import app.utils.notification as notif_module


class _Resp:
    ok = True


def _fake_session(monkeypatch, behaviour):
    calls = []

    def post(url, json=None, headers=None, **kwargs):
        calls.append((url, kwargs))
        outcome = behaviour[url]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(sn.session, "post", post)
    return calls


def test_one_failing_webhook_means_not_delivered(monkeypatch):
    monkeypatch.setattr(sn, "WEBHOOK_ADDRESS", ["http://a/hook", "http://b/hook"])
    _fake_session(monkeypatch, {
        "http://a/hook": _Resp(),
        "http://b/hook": ConnectionError("down"),
    })
    assert sn.send([{"x": 1}]) is False


def test_all_webhooks_ok_means_delivered(monkeypatch):
    monkeypatch.setattr(sn, "WEBHOOK_ADDRESS", ["http://a/hook", "http://b/hook"])
    _fake_session(monkeypatch, {"http://a/hook": _Resp(), "http://b/hook": _Resp()})
    assert sn.send([{"x": 1}]) is True


def test_post_has_a_timeout(monkeypatch):
    monkeypatch.setattr(sn, "WEBHOOK_ADDRESS", ["http://a/hook"])
    calls = _fake_session(monkeypatch, {"http://a/hook": _Resp()})
    sn.send([{"x": 1}])
    assert calls and calls[0][1].get("timeout") is not None


def test_notification_queue_is_bounded(monkeypatch):
    assert notif_module.queue.maxlen is not None
    monkeypatch.setattr(notif_module, "WEBHOOK_ADDRESS", ["http://a/hook"])
    notif_module.queue.clear()
    before = notif_module.dropped_notifications
    for _ in range(notif_module.queue.maxlen + 5):
        notif_module.notify(notif_module.UserNotification(username="u"))
    assert len(notif_module.queue) == notif_module.queue.maxlen
    assert notif_module.dropped_notifications == before + 5
    notif_module.queue.clear()
