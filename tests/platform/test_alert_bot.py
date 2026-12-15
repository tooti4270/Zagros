"""Operator alert bot: encrypted token, test message, /status, alert
trigger/dedup/cooldown/recovery — all against a mock Telegram Bot API.
No real token exists in these tests (the operator enters his own later).
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.persistence.cipher import SecretsCipher  # noqa: E402
from app.platform import alert_bot  # noqa: E402
from app.platform.alert_bot import (  # noqa: E402
    AlertBotError,
    AlertBotService,
    evaluate,
    format_status,
    load_settings,
    public_view,
    save_settings,
)

TOKEN = "123456789:AAFakeTokenForTestsOnly_0123456789ab"
CHAT = "424242"


class _FakeSF:
    def __init__(self):
        self.store: dict = {}

    def __call__(self):
        return _FakeSession(self.store)


class _FakeSession:
    def __init__(self, store):
        self._store = store

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, model, key):
        return self._store.get(key)

    def add(self, row):
        self._store[row.key] = row

    def commit(self):
        pass


class MockTelegram:
    """Records Bot API calls; serves queued getUpdates."""

    def __init__(self, updates=None, fail_send=False):
        self.calls: list[tuple[str, dict]] = []
        self.updates = updates or []
        self.fail_send = fail_send

    def __call__(self, method, token, payload):
        assert token == TOKEN, "transport must receive the decrypted token"
        self.calls.append((method, dict(payload)))
        if method == "getMe":
            return {"id": 123456789, "username": "panel_alert_test_bot"}
        if method == "getUpdates":
            out, self.updates = self.updates, []
            return out
        if method == "sendMessage":
            if self.fail_send:
                raise RuntimeError(f"network down for bot{TOKEN}")
            return {"message_id": len(self.calls)}
        raise AssertionError(method)

    @property
    def sent(self):
        return [p for m, p in self.calls if m == "sendMessage"]


def _health(*, core_state="running", core_health="healthy", disk=40.0,
            node_status="connected", node_last_seen="2026-12-11T10:00:00+00:00"):
    return {
        "cores": [
            {"core_id": "xray", "name": "Xray", "state": core_state,
             "health": core_health, "enabled": True, "message": ""},
            {"core_id": "hysteria", "name": "Hysteria2", "state": "running",
             "health": "healthy", "enabled": True, "message": ""},
            {"core_id": "pptp", "name": "PPTP", "state": "stopped",
             "health": "unknown", "enabled": False, "message": ""},
        ],
        "nodes": [
            {"node_id": 1, "name": "amsterdam", "status": node_status,
             "last_seen": node_last_seen},
            {"node_id": 2, "name": "pending-node", "status": "pending",
             "last_seen": None},
        ],
        "users_online": 3, "users_total": 10,
        "resources": {"cpu": 25.0, "mem": 55.0, "disk": disk,
                      "mem_used": 1_100_000_000, "mem_total": 2_000_000_000,
                      "disk_used": int(disk * 600_000_000),
                      "disk_total": 60_000_000_000},
    }


def _service(health=None, transport=None, clock=None, configure=True):
    sf = _FakeSF()
    cipher = SecretsCipher.from_master_secret("test-master-secret-0123456789")
    if configure:
        save_settings(sf, cipher,
                      {**alert_bot.DEFAULTS, "enabled": True, "chat_id": CHAT},
                      token=TOKEN)
    runtime = SimpleNamespace(session_factory=sf, cipher=cipher)
    state = {"health": health if health is not None else _health()}
    now = {"t": 1_000_000.0}

    async def provider():
        return state["health"]

    svc = AlertBotService(
        runtime, transport=transport or MockTelegram(),
        health_provider=provider,
        clock=clock or (lambda: now["t"]))
    return svc, sf, cipher, state, now


@pytest.fixture(autouse=True)
def _clean_panel_errors():
    alert_bot._reset_panel_errors()
    yield
    alert_bot._reset_panel_errors()


# --------------------------------------------------------------------- #
# storage / validation
# --------------------------------------------------------------------- #
def test_token_stored_encrypted_and_never_exposed():
    svc, sf, cipher, _, _ = _service()
    raw = sf.store[alert_bot.KV_SETTINGS].value_json
    assert TOKEN not in str(raw)
    assert raw["token_enc"].startswith("v1:")
    view = public_view(sf, cipher)
    assert view["token_set"] is True and view["configured"] is True
    assert TOKEN not in str(view) and "token_enc" not in view
    assert alert_bot.decrypt_token(cipher, load_settings(sf)) == TOKEN


def test_token_and_chat_validation():
    with pytest.raises(AlertBotError):
        alert_bot.validate_token("not-a-token")
    with pytest.raises(AlertBotError):
        alert_bot.validate_chat_id("@username")
    assert alert_bot.validate_chat_id("-1001234567890") == "-1001234567890"
    assert alert_bot._sanitize(f"failed bot{TOKEN}/sendMessage", TOKEN) \
        == "failed bot***/sendMessage"


def test_clear_token_and_keep_token():
    svc, sf, cipher, _, _ = _service()
    save_settings(sf, cipher, {**alert_bot.DEFAULTS, "chat_id": CHAT})
    assert public_view(sf, cipher)["token_set"] is True  # kept
    save_settings(sf, cipher, {**alert_bot.DEFAULTS, "chat_id": CHAT},
                  clear_token=True)
    assert public_view(sf, cipher)["token_set"] is False


# --------------------------------------------------------------------- #
# test message flow
# --------------------------------------------------------------------- #
def test_test_message_flow_against_mock_api():
    transport = MockTelegram()
    svc, sf, cipher, _, _ = _service(transport=transport)
    result = svc.send_test()
    assert result == {"ok": True, "bot_username": "panel_alert_test_bot"}
    assert [m for m, _ in transport.calls] == ["getMe", "sendMessage"]
    assert transport.sent[0]["chat_id"] == CHAT
    assert "پیام آزمایشی" in transport.sent[0]["text"]
    assert "/status" in transport.sent[0]["text"]
    assert public_view(sf, cipher)["bot_username"] == "panel_alert_test_bot"


def test_test_message_requires_token_and_chat():
    svc, *_ = _service(configure=False)
    with pytest.raises(AlertBotError):
        svc.send_test()


# --------------------------------------------------------------------- #
# /status
# --------------------------------------------------------------------- #
def test_status_reply_content_and_stranger_ignored():
    updates = [
        {"update_id": 10, "message": {"chat": {"id": int(CHAT)},
                                      "text": "/status"}},
        {"update_id": 11, "message": {"chat": {"id": 999999},
                                      "text": "/status"}},
    ]
    transport = MockTelegram(updates=updates)
    svc, sf, cipher, _, _ = _service(transport=transport)
    out = asyncio.run(svc.poll_updates())
    assert out["handled"] == 1
    assert len(transport.sent) == 1  # stranger got silence
    text = transport.sent[0]["text"]
    assert transport.sent[0]["chat_id"] == CHAT
    for needle in ("وضعیت پنل", "هسته‌ها: 2 از 3", "Xray", "Hysteria2",
                   "نودها: 1 از 2", "amsterdam", "دیسک: 40٪",
                   "رم: 55٪", "CPU): 25٪", "آنلاین: 3 از 10"):
        assert needle in text, needle
    # offset persisted past both updates
    assert alert_bot.load_state(sf)["update_offset"] == 12


def test_start_reveals_own_chat_id_only_before_configuration():
    sf = _FakeSF()
    cipher = SecretsCipher.from_master_secret("test-master-secret-0123456789")
    save_settings(sf, cipher, {**alert_bot.DEFAULTS, "enabled": False},
                  token=TOKEN)
    runtime = SimpleNamespace(session_factory=sf, cipher=cipher)
    transport = MockTelegram(updates=[
        {"update_id": 1, "message": {"chat": {"id": 777}, "text": "/start"}}])

    async def provider():
        return _health()

    svc = AlertBotService(runtime, transport=transport,
                          health_provider=provider)
    asyncio.run(svc.poll_updates())
    assert len(transport.sent) == 1
    assert "777" in transport.sent[0]["text"]


def test_format_status_no_nodes():
    health = _health()
    health["nodes"] = []
    assert "نودی ثبت نشده" in format_status(health)


# --------------------------------------------------------------------- #
# alert trigger / dedup / cooldown / recovery
# --------------------------------------------------------------------- #
def test_core_down_alerts_after_confirmation_then_dedup_and_recovery():
    transport = MockTelegram()
    svc, sf, cipher, state, now = _service(
        health=_health(core_state="error", core_health="unhealthy"),
        transport=transport)
    first = asyncio.run(svc.run_check())
    assert first["sent"] == [] and transport.sent == []  # anti-flap
    second = asyncio.run(svc.run_check())
    assert second["sent"] == ["core:xray"]
    assert "هشدار پنل" in transport.sent[0]["text"]
    assert "Xray" in transport.sent[0]["text"]
    # dedup inside cooldown
    third = asyncio.run(svc.run_check())
    assert third["sent"] == [] and len(transport.sent) == 1
    # repeat after cooldown (30 min default)
    now["t"] += 31 * 60
    fourth = asyncio.run(svc.run_check())
    assert fourth["sent"] == ["core:xray"]
    assert "هنوز پابرجاست" in transport.sent[1]["text"]
    # recovery
    state["health"] = _health()
    fifth = asyncio.run(svc.run_check())
    assert fifth["recovered"] == ["core:xray"]
    assert "برطرف شد" in transport.sent[2]["text"]
    assert public_view(sf, cipher)["active_alerts"] == []


def test_flap_never_alerts():
    transport = MockTelegram()
    svc, _, _, state, _ = _service(
        health=_health(core_state="error", core_health="unhealthy"),
        transport=transport)
    asyncio.run(svc.run_check())
    state["health"] = _health()  # recovered before confirmation
    out = asyncio.run(svc.run_check())
    assert out["sent"] == [] and out["recovered"] == []
    assert transport.sent == []


def test_disk_full_and_node_disconnect_alert():
    transport = MockTelegram()
    svc, *_ = _service(
        health=_health(disk=95.0, node_status="error"),
        transport=transport)
    asyncio.run(svc.run_check())
    out = asyncio.run(svc.run_check())
    assert sorted(out["sent"]) == ["disk:full", "node:1"]
    texts = " ".join(p["text"] for p in transport.sent)
    assert "دیسک سرور تقریباً پر شده" in texts and "95٪" in texts
    assert "قطع شده" in texts and "amsterdam" in texts
    # the never-paired pending node is not an incident
    assert "pending-node" not in texts


def test_panel_5xx_alerts_once_without_recovery_noise():
    transport = MockTelegram()
    svc, *_ = _service(transport=transport)
    alert_bot.note_panel_error(500, "/api/zagros/users/123")
    alert_bot.note_panel_error(500, "/api/zagros/users/456")
    out = asyncio.run(svc.run_check())
    assert out["sent"] == ["panel:http:500 /api/zagros"]
    assert "2 بار" in transport.sent[0]["text"]
    assert "123" not in transport.sent[0]["text"]  # ids never leak
    out = asyncio.run(svc.run_check())
    assert out["recovered"] == [] and len(transport.sent) == 1


def test_health_collection_failure_is_a_panel_alert():
    transport = MockTelegram()
    sf = _FakeSF()
    cipher = SecretsCipher.from_master_secret("test-master-secret-0123456789")
    save_settings(sf, cipher,
                  {**alert_bot.DEFAULTS, "enabled": True, "chat_id": CHAT},
                  token=TOKEN)
    runtime = SimpleNamespace(session_factory=sf, cipher=cipher)

    async def boom():
        raise RuntimeError("db gone")

    svc = AlertBotService(runtime, transport=transport, health_provider=boom)
    asyncio.run(svc.run_check())
    out = asyncio.run(svc.run_check())
    assert out["sent"] == ["panel:health"]
    assert "خطای داخلی پنل" in transport.sent[0]["text"]


def test_send_failure_retries_and_never_stores_token_in_error():
    transport = MockTelegram(fail_send=True)
    svc, sf, cipher, _, _ = _service(
        health=_health(core_state="error", core_health="unhealthy"),
        transport=transport)
    asyncio.run(svc.run_check())
    out = asyncio.run(svc.run_check())
    assert out["sent"] == [] and out["errors"]
    assert TOKEN not in str(out) and TOKEN not in str(alert_bot.load_state(sf))
    transport.fail_send = False
    out = asyncio.run(svc.run_check())  # retried, not marked alerted
    assert out["sent"] == ["core:xray"]


def test_unconfigured_and_disabled_are_skipped():
    svc, *_ = _service(configure=False)
    assert asyncio.run(svc.run_check()) == {"skipped": True}
    assert asyncio.run(svc.poll_updates()) == {"skipped": True}


def test_evaluate_respects_toggles_and_disabled_cores():
    cfg = {**alert_bot.DEFAULTS, "notify_disk": False}
    conditions = evaluate(_health(disk=99.0), cfg)
    assert conditions == []  # disk off; disabled pptp + pending node silent
    degraded = evaluate(_health(core_health="degraded"),
                        dict(alert_bot.DEFAULTS))
    assert [c["key"] for c in degraded] == ["core-degraded:xray"]
