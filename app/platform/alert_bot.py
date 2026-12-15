"""Dedicated operator ALERT bot (Telegram) — notifications only, NOT sales.

the operator's ruling: a separate bot configured in the main panel Settings.  The
operator pastes a BotFather token + their admin chat id into Settings
(never into chat with anyone); the panel then

* pushes alerts for core down/degraded, node disconnect, disk full and
  panel errors (5xx responses + health-collection failures),
* answers ``/status`` in the bot with a cores/nodes/disk/CPU/RAM health
  summary on demand (only to the configured chat — strangers get silence),
* de-duplicates: a condition must persist for ``CONFIRMATIONS`` checks
  before it alerts, repeats are throttled by a cooldown, and a recovery
  message is sent when an alerted condition clears.

The token is stored AES-256-GCM encrypted (``runtime.cipher``, the same
secrets cipher as account credentials) in the settings KV table and is
never logged, never returned by the API and never put in an audit detail.
Telegram calls go through an injectable transport so tests run against a
mock Bot API — no real token is needed to prove the flows.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from app.platform import settings_kv

logger = logging.getLogger(__name__)

KV_SETTINGS = "alert_bot.settings.v1"
KV_STATE = "alert_bot.state.v1"
_TOKEN_AAD = "alert-bot:telegram-token"

CHECK_INTERVAL_SECONDS = 60
POLL_INTERVAL_SECONDS = 15
# A condition must be seen on this many consecutive checks before it
# alerts (2 x 60 s): a core restarting or a node blipping for one tick
# never pages the operator.
CONFIRMATIONS = 2

_TOKEN_RE = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{30,}$")
_CHAT_RE = re.compile(r"^-?\d+$")

DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "chat_id": "",
    "disk_threshold_pct": 90,
    "cooldown_minutes": 30,
    "notify_core": True,
    "notify_node": True,
    "notify_disk": True,
    "notify_panel": True,
}


class AlertBotError(Exception):
    """Operator-facing failure; message is always token-free."""


# --------------------------------------------------------------------- #
# Telegram transport (injectable for tests)
# --------------------------------------------------------------------- #
# transport(method, token, payload) -> Telegram "result" payload.
Transport = Callable[[str, str, dict], Any]


def _sanitize(text: Any, token: str = "") -> str:
    out = str(text or "")
    if token:
        out = out.replace(token, "***")
    # Belt and braces: a bot URL embeds the token in its path.
    out = re.sub(r"bot\d{5,}:[A-Za-z0-9_-]{10,}", "bot***", out)
    return out[:500]


def default_transport(method: str, token: str, payload: dict) -> Any:
    import requests

    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/{method}",
            json=payload, timeout=20)
    except Exception as exc:  # noqa: BLE001 - re-raised sanitized
        raise AlertBotError(
            f"Telegram API unreachable: {_sanitize(exc, token)}") from None
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        raise AlertBotError(
            f"Telegram API returned HTTP {resp.status_code}") from None
    if not data.get("ok"):
        desc = _sanitize(data.get("description") or resp.status_code, token)
        raise AlertBotError(f"Telegram API error: {desc}")
    return data.get("result")


# --------------------------------------------------------------------- #
# panel-error capture (fed by the HTTP middleware in app/__init__.py)
# --------------------------------------------------------------------- #
_panel_errors: dict[str, dict[str, Any]] = {}
_panel_errors_lock = threading.Lock()


def note_panel_error(status_code: int, path: str) -> None:
    """Record one 5xx response for the next alert check (in-memory only).

    The path is reduced to its first two segments so ids/usernames in a
    URL never ride into a Telegram message.
    """
    parts = [p for p in str(path or "/").split("/") if p][:2]
    signature = f"{int(status_code)} /{'/'.join(parts)}"
    with _panel_errors_lock:
        row = _panel_errors.setdefault(
            signature, {"count": 0, "first_at": time.time()})
        row["count"] += 1
        row["last_at"] = time.time()


def drain_panel_errors() -> dict[str, dict[str, Any]]:
    with _panel_errors_lock:
        out = dict(_panel_errors)
        _panel_errors.clear()
        return out


def _reset_panel_errors() -> None:  # tests
    with _panel_errors_lock:
        _panel_errors.clear()


# --------------------------------------------------------------------- #
# settings storage (token encrypted at rest)
# --------------------------------------------------------------------- #
def load_settings(session_factory) -> dict[str, Any]:
    raw = settings_kv.load(session_factory, KV_SETTINGS, {}) or {}
    cfg = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    cfg["token_enc"] = raw.get("token_enc") or ""
    return cfg


def save_settings(session_factory, cipher, cfg: dict[str, Any],
                  *, token: str | None = None,
                  clear_token: bool = False) -> dict[str, Any]:
    """Persist *cfg*; ``token=None`` keeps the stored token, a string
    replaces it (encrypted), ``clear_token`` removes it."""
    current = load_settings(session_factory)
    stored = {k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS}
    if clear_token:
        stored["token_enc"] = ""
    elif token:
        stored["token_enc"] = cipher.encrypt_json(
            {"token": token}, aad=_TOKEN_AAD)
    else:
        stored["token_enc"] = current.get("token_enc") or ""
    settings_kv.save(session_factory, KV_SETTINGS, stored)
    return load_settings(session_factory)


def decrypt_token(cipher, cfg: dict[str, Any]) -> str:
    blob = cfg.get("token_enc") or ""
    if not blob:
        return ""
    try:
        return str(cipher.decrypt_json(blob, aad=_TOKEN_AAD).get("token") or "")
    except Exception:  # noqa: BLE001 - wrong key/tamper: act unconfigured
        logger.warning("alert bot token failed to decrypt; treating as unset")
        return ""


def validate_token(token: str) -> str:
    token = str(token or "").strip()
    if not _TOKEN_RE.match(token):
        raise AlertBotError(
            "فرمت توکن ربات درست نیست — توکن را کامل از BotFather کپی کنید "
            "(شکل آن مثل 123456789:AA… است).")
    return token


def validate_chat_id(chat_id: Any) -> str:
    chat_id = str(chat_id if chat_id is not None else "").strip()
    if chat_id and not _CHAT_RE.match(chat_id):
        raise AlertBotError(
            "شناسهٔ چت باید فقط عدد باشد (برای گروه با منفی شروع می‌شود).")
    return chat_id


def load_state(session_factory) -> dict[str, Any]:
    raw = settings_kv.load(session_factory, KV_STATE, {}) or {}
    return raw if isinstance(raw, dict) else {}


def save_state(session_factory, state: dict[str, Any]) -> None:
    settings_kv.save(session_factory, KV_STATE, state)


def public_view(session_factory, cipher) -> dict[str, Any]:
    """Settings + live state for the UI — the token itself never leaves."""
    cfg = load_settings(session_factory)
    state = load_state(session_factory)
    token_set = bool(decrypt_token(cipher, cfg)) if cfg.get("token_enc") else False
    active = [
        {"key": key, "title": row.get("title") or key,
         "since": row.get("first_seen")}
        for key, row in (state.get("conditions") or {}).items()
        if row.get("alerted_at")
    ]
    return {
        **{k: cfg[k] for k in DEFAULTS},
        "token_set": token_set,
        "configured": bool(token_set and cfg.get("chat_id")),
        "bot_username": state.get("bot_username") or "",
        "last_check_at": state.get("last_check_at"),
        "last_poll_at": state.get("last_poll_at"),
        "last_error": state.get("last_error") or "",
        "active_alerts": active,
        "check_interval_seconds": CHECK_INTERVAL_SECONDS,
    }


# --------------------------------------------------------------------- #
# health collection + evaluation (shared by alerts and /status)
# --------------------------------------------------------------------- #
async def collect_health(runtime) -> dict[str, Any]:
    """One health snapshot from the SAME sources the dashboard uses:
    ``runtime.dashboard.snapshot()`` (cores + nodes) and the resource
    sampler (CPU/RAM/disk).  No second poll of anything."""
    from app.platform.resource_history import sample_resources

    snapshot = await runtime.dashboard.snapshot()
    return {
        "cores": [
            {"core_id": c.core_id, "name": c.name or c.core_id,
             "state": c.state, "health": c.health, "enabled": bool(c.enabled),
             "message": c.message or ""}
            for c in snapshot.cores
        ],
        "nodes": [
            {"node_id": n.node_id, "name": n.name, "status": n.status,
             "last_seen": n.last_seen.isoformat() if n.last_seen else None}
            for n in snapshot.nodes
        ],
        "users_online": snapshot.users_online,
        "users_total": snapshot.users_total,
        "resources": sample_resources(),
    }


def evaluate(health: dict[str, Any], cfg: dict[str, Any]) -> list[dict]:
    """Current alert conditions.  Each: key/kind/title/detail/confirmations."""
    out: list[dict] = []
    if cfg.get("notify_core", True):
        for core in health.get("cores") or []:
            if not core.get("enabled"):
                continue  # deliberately disabled/stopped by the operator
            state, health_s = core.get("state"), core.get("health")
            if state == "error" or health_s == "unhealthy":
                out.append({
                    "key": f"core:{core['core_id']}", "kind": "core",
                    "title": f"هستهٔ {core.get('name') or core['core_id']} از کار افتاده",
                    "detail": f"وضعیت: {state} · سلامت: {health_s}"
                              + (f" · {core['message']}" if core.get("message") else ""),
                    "confirmations": CONFIRMATIONS,
                })
            elif health_s == "degraded" and state == "running":
                out.append({
                    "key": f"core-degraded:{core['core_id']}", "kind": "core",
                    "title": f"هستهٔ {core.get('name') or core['core_id']} ناسالم/کند شده (degraded)",
                    "detail": f"وضعیت: {state} · سلامت: {health_s}"
                              + (f" · {core['message']}" if core.get("message") else ""),
                    "confirmations": CONFIRMATIONS,
                })
    if cfg.get("notify_node", True):
        for node in health.get("nodes") or []:
            # Only a node that WAS connected can "disconnect": a pending,
            # never-paired node is setup-in-progress, not an incident.
            if node.get("status") != "connected" and node.get("last_seen"):
                out.append({
                    "key": f"node:{node['node_id']}", "kind": "node",
                    "title": f"نود «{node.get('name')}» قطع شده",
                    "detail": f"وضعیت نود: {node.get('status')} · آخرین دیده‌شدن: "
                              f"{node.get('last_seen')}",
                    "confirmations": CONFIRMATIONS,
                })
    if cfg.get("notify_disk", True):
        res = health.get("resources") or {}
        pct = float(res.get("disk") or 0)
        threshold = float(cfg.get("disk_threshold_pct") or 90)
        if res.get("disk_total") and pct >= threshold:
            out.append({
                "key": "disk:full", "kind": "disk",
                "title": "دیسک سرور تقریباً پر شده",
                "detail": f"مصرف دیسک {pct:.0f}٪ است "
                          f"({_gb(res.get('disk_used'))} از {_gb(res.get('disk_total'))}) — "
                          f"آستانهٔ هشدار {threshold:.0f}٪",
                "confirmations": CONFIRMATIONS,
            })
    return out


def _gb(value: Any) -> str:
    try:
        return f"{int(value or 0) / 1e9:.1f} گیگ"
    except (TypeError, ValueError):
        return "؟"


def _now_fa() -> str:
    try:
        from zoneinfo import ZoneInfo

        now = datetime.now(ZoneInfo("Asia/Tehran"))
    except Exception:  # noqa: BLE001
        now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%d %H:%M")


def format_status(health: dict[str, Any]) -> str:
    """The /status reply: cores, nodes, disk/CPU/RAM, users — Persian."""
    cores = health.get("cores") or []
    running = [c for c in cores if c.get("state") == "running"
               and c.get("health") != "unhealthy"]
    lines = ["📊 وضعیت پنل", ""]
    icon = "🟢" if len(running) == len(cores) else "🔴"
    lines.append(f"{icon} هسته‌ها: {len(running)} از {len(cores)} در حال اجرا")
    for core in cores:
        ok = core.get("state") == "running" and core.get("health") != "unhealthy"
        mark = "✅" if ok else ("⏸" if not core.get("enabled") else "❌")
        lines.append(f"  {mark} {core.get('name') or core['core_id']} — "
                     f"{core.get('state')}/{core.get('health')}")
    nodes = health.get("nodes") or []
    lines.append("")
    if not nodes:
        lines.append("🖥 نودها: نودی ثبت نشده")
    else:
        connected = [n for n in nodes if n.get("status") == "connected"]
        icon = "🟢" if len(connected) == len(nodes) else "🔴"
        lines.append(f"{icon} نودها: {len(connected)} از {len(nodes)} متصل")
        for node in nodes:
            mark = "✅" if node.get("status") == "connected" else "❌"
            lines.append(f"  {mark} {node.get('name')} — {node.get('status')}")
    res = health.get("resources") or {}
    lines += [
        "",
        f"💾 دیسک: {float(res.get('disk') or 0):.0f}٪ "
        f"({_gb(res.get('disk_used'))} از {_gb(res.get('disk_total'))})",
        f"🧠 رم: {float(res.get('mem') or 0):.0f}٪ "
        f"({_gb(res.get('mem_used'))} از {_gb(res.get('mem_total'))})",
        f"⚙️ پردازنده (CPU): {float(res.get('cpu') or 0):.0f}٪",
        f"👥 کاربران آنلاین: {health.get('users_online', 0)} "
        f"از {health.get('users_total', 0)}",
        "",
        f"⏰ {_now_fa()} (تهران) — برای تازه‌سازی دوباره /status بفرستید.",
    ]
    return "\n".join(lines)


HELP_TEXT = (
    "🤖 ربات هشدار پنل\n\n"
    "این ربات فقط برای اطلاع‌رسانی به مدیر پنل است (فروش نیست).\n"
    "• /status — وضعیت هسته‌ها، نودها، دیسک، رم و CPU\n"
    "• هشدارها (قطع هسته/نود، پر شدن دیسک، خطای پنل) خودکار همین‌جا می‌آیند\n"
    "• وقتی مشکل رفع شود، پیام «برطرف شد» می‌آید."
)


# --------------------------------------------------------------------- #
# the service: one check tick + one update-poll tick
# --------------------------------------------------------------------- #
class AlertBotService:
    def __init__(self, runtime, *, transport: Transport | None = None,
                 health_provider: Callable[[], Awaitable[dict]] | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self._runtime = runtime
        self._sf = runtime.session_factory
        self._cipher = runtime.cipher
        self._transport = transport or default_transport
        self._health_provider = health_provider
        self._clock = clock

    # -- plumbing ----------------------------------------------------- #
    def _cfg_and_token(self) -> tuple[dict, str]:
        cfg = load_settings(self._sf)
        return cfg, decrypt_token(self._cipher, cfg)

    def _send(self, token: str, chat_id: str, text: str) -> Any:
        return self._transport("sendMessage", token,
                               {"chat_id": chat_id, "text": text})

    async def _health(self) -> dict:
        if self._health_provider is not None:
            return await self._health_provider()
        return await collect_health(self._runtime)

    # -- test message ------------------------------------------------- #
    def send_test(self, *, token_override: str = "",
                  chat_override: str = "") -> dict:
        cfg, token = self._cfg_and_token()
        token = validate_token(token_override) if token_override else token
        chat_id = validate_chat_id(chat_override) if chat_override \
            else str(cfg.get("chat_id") or "")
        if not token:
            raise AlertBotError("اول توکن ربات را وارد و ذخیره کنید.")
        if not chat_id:
            raise AlertBotError("اول شناسهٔ چت مدیر را وارد و ذخیره کنید.")
        me = self._transport("getMe", token, {}) or {}
        username = str(me.get("username") or "")
        self._send(token, chat_id,
                   "✅ پیام آزمایشی ربات هشدار پنل\n\n"
                   "اتصال درست است. از این به بعد هشدارهای پنل "
                   "(قطع هسته/نود، پر شدن دیسک، خطای پنل) همین‌جا می‌آید.\n"
                   "برای دیدن وضعیت، /status بفرستید.")
        state = load_state(self._sf)
        if username:
            state["bot_username"] = username
        state["last_error"] = ""
        save_state(self._sf, state)
        return {"ok": True, "bot_username": username}

    # -- alert check tick --------------------------------------------- #
    async def run_check(self) -> dict:
        cfg, token = self._cfg_and_token()
        if not cfg.get("enabled") or not token or not cfg.get("chat_id"):
            return {"skipped": True}
        now = self._clock()
        conditions: list[dict] = []
        try:
            health = await self._health()
            conditions = evaluate(health, cfg)
        except Exception as exc:  # noqa: BLE001 - that IS the panel error
            if cfg.get("notify_panel", True):
                conditions = [{
                    "key": "panel:health", "kind": "panel",
                    "title": "خطای داخلی پنل (بررسی سلامت انجام نشد)",
                    "detail": _sanitize(f"{type(exc).__name__}: {exc}", token),
                    "confirmations": CONFIRMATIONS,
                }]
        if cfg.get("notify_panel", True):
            for signature, row in drain_panel_errors().items():
                conditions.append({
                    "key": f"panel:http:{signature}", "kind": "panel-event",
                    "title": "خطای پنل (پاسخ ۵xx)",
                    "detail": f"{signature} — {row.get('count', 1)} بار "
                              "از بررسی قبلی تا حالا",
                    "confirmations": 1,
                })
        else:
            drain_panel_errors()

        state = load_state(self._sf)
        tracked: dict[str, dict] = dict(state.get("conditions") or {})
        cooldown = max(1, int(cfg.get("cooldown_minutes") or 30)) * 60
        sent: list[str] = []
        recovered: list[str] = []
        errors: list[str] = []
        current_keys = set()

        for cond in conditions:
            key = cond["key"]
            current_keys.add(key)
            row = tracked.get(key) or {
                "first_seen": now, "seen": 0, "alerted_at": None,
                "last_sent_at": None}
            row["seen"] = int(row.get("seen") or 0) + 1
            row["title"] = cond["title"]
            row["kind"] = cond["kind"]
            due = row["seen"] >= int(cond.get("confirmations") or 1) and (
                not row.get("last_sent_at")
                or now - float(row["last_sent_at"]) >= cooldown)
            if due:
                repeat = bool(row.get("alerted_at"))
                text = (f"{'🔁 هنوز پابرجاست' if repeat else '🚨 هشدار پنل'}\n\n"
                        f"{cond['title']}\n{cond['detail']}\n\n"
                        f"⏰ {_now_fa()} (تهران)")
                try:
                    self._send(token, str(cfg["chat_id"]), text)
                    row["alerted_at"] = row.get("alerted_at") or now
                    row["last_sent_at"] = now
                    sent.append(key)
                except Exception as exc:  # noqa: BLE001 - retry next tick
                    errors.append(_sanitize(exc, token))
            tracked[key] = row

        for key in list(tracked):
            if key in current_keys:
                continue
            row = tracked.pop(key)
            # Panel 5xx events are momentary: no "recovered" noise.
            if row.get("alerted_at") and row.get("kind") != "panel-event":
                try:
                    self._send(token, str(cfg["chat_id"]),
                               f"✅ برطرف شد\n\n{row.get('title') or key} "
                               "دیگر دیده نمی‌شود.\n\n"
                               f"⏰ {_now_fa()} (تهران)")
                    recovered.append(key)
                except Exception as exc:  # noqa: BLE001
                    errors.append(_sanitize(exc, token))
                    tracked[key] = row  # retry the recovery next tick

        state["conditions"] = tracked
        state["last_check_at"] = now
        state["last_error"] = errors[0] if errors else ""
        save_state(self._sf, state)
        if errors:
            logger.warning("alert bot send failed: %s", errors[0])
        return {"skipped": False, "conditions": sorted(current_keys),
                "sent": sent, "recovered": recovered, "errors": errors}

    # -- /status polling tick ----------------------------------------- #
    async def poll_updates(self) -> dict:
        cfg, token = self._cfg_and_token()
        if not token:
            return {"skipped": True}
        # Poll while enabled; also poll with only a token saved so the
        # operator can discover their chat id via /start (see below).
        if not cfg.get("enabled") and cfg.get("chat_id"):
            return {"skipped": True}
        state = load_state(self._sf)
        offset = int(state.get("update_offset") or 0)
        try:
            updates = self._transport(
                "getUpdates", token,
                {"offset": offset, "timeout": 0,
                 "allowed_updates": ["message"]}) or []
        except Exception as exc:  # noqa: BLE001
            state["last_error"] = _sanitize(exc, token)
            save_state(self._sf, state)
            logger.warning("alert bot poll failed: %s", state["last_error"])
            return {"skipped": False, "error": state["last_error"]}

        handled = 0
        for update in updates:
            offset = max(offset, int(update.get("update_id") or 0) + 1)
            message = update.get("message") or {}
            chat_id = str((message.get("chat") or {}).get("id") or "")
            text = str(message.get("text") or "").strip()
            command = text.split()[0].split("@")[0].lower() if text else ""
            if not chat_id or command not in ("/status", "/start", "/help"):
                continue
            configured = str(cfg.get("chat_id") or "")
            try:
                if configured and chat_id == configured:
                    if command == "/status":
                        try:
                            reply = format_status(await self._health())
                        except Exception as exc:  # noqa: BLE001
                            reply = ("🔴 بررسی سلامت پنل انجام نشد:\n"
                                     + _sanitize(
                                         f"{type(exc).__name__}: {exc}", token))
                    else:
                        reply = HELP_TEXT
                    self._send(token, chat_id, reply)
                    handled += 1
                elif not configured and command in ("/start", "/help"):
                    # Setup helper: reveal only the sender's own chat id,
                    # only while no chat is configured yet.
                    self._send(token, chat_id,
                               "🤖 ربات هشدار پنل\n\n"
                               f"شناسهٔ چت شما: {chat_id}\n"
                               "همین عدد را در پنل، تنظیمات ← عمومی ← "
                               "«ربات هشدار» وارد و ذخیره کنید، بعد دکمهٔ "
                               "«پیام آزمایشی» را بزنید.")
                    handled += 1
                # Configured chat exists and this is a stranger: silence.
            except Exception as exc:  # noqa: BLE001
                state["last_error"] = _sanitize(exc, token)
                logger.warning("alert bot reply failed: %s",
                               state["last_error"])
        state["update_offset"] = offset
        state["last_poll_at"] = self._clock()
        save_state(self._sf, state)
        return {"skipped": False, "updates": len(updates), "handled": handled}
