"""Scheduled backups, delivered through the operator alert bot.

The operator configures *when* (daily by default, Asia/Tehran) and how many
archives to keep; the panel builds the archive with
:mod:`app.platform.backup_store`, **verifies it against its own manifest
checksums**, and uploads it to the operator's Telegram through the SAME
alert-bot configuration used for panel alerts (Settings → General →
«ربات هشدار») — no second bot to set up.  A legacy dedicated backup bot
(token/chat saved by older versions) is honoured as a fallback so existing
installs keep delivering.  When neither is configured the archive is still
built and kept on the server, with a Persian warning recorded where the UI
shows it — an unconfigured bot must never silently mean "no backup".

Credentials are stored **encrypted** and are never sent back to the UI in
the clear — the dashboard receives a mask, and writing an empty token keeps
the stored one.

Two honest limits are enforced rather than discovered the hard way:

* Telegram's Bot API accepts files up to **50 MB**. A bigger archive is kept on
  the server and reported as such instead of failing at upload time.
* A backup is only as good as its last successful run, so every attempt records
  its outcome where the UI can see it.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests

from app import logger
from app.platform import backup_store

SETTINGS_KEY = "backup_service"
_AAD = "backup-service.token"
TELEGRAM_MAX_BYTES = 50 * 1024 * 1024  # Bot API hard limit
_TELEGRAM_API = "https://api.telegram.org"
# Telegram caps a sendDocument caption at 1024 characters; leave room for
# the fixed "Zagros backup <utc> (<kb> KB)" footer line.
_CAPTION_MAX = 200
_DESC_MAX = 700
_CRON_FIELDS = 5
_CRON_TOKEN = re.compile(r"^[\d*/,\-\s]+$")

PRESETS = ("hourly", "daily", "weekly", "cron")
DEFAULT_TIMEZONE = "Asia/Tehran"


def _valid_timezone(name: str | None) -> str:
    """A zone name ZoneInfo can actually load, else the default."""
    candidate = str(name or "").strip() or DEFAULT_TIMEZONE
    if candidate.upper() in ("UTC", "GMT", "Z"):
        return "UTC"
    try:
        from zoneinfo import ZoneInfo

        ZoneInfo(candidate)
        return candidate
    except Exception:  # noqa: BLE001 - unknown zone / no tzdata
        return DEFAULT_TIMEZONE


class BackupServiceError(RuntimeError):
    """Raised when the scheduled service cannot be configured or run."""


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #
@dataclass
class BackupServiceSettings:
    enabled: bool = False
    schedule: str = "daily"          # hourly | daily | weekly | cron
    cron: str = "0 3 * * *"          # used verbatim when schedule == "cron"
    at_hour: int = 3                 # daily / weekly
    at_minute: int = 0
    weekday: int = 0                 # weekly: 0 = Monday
    chat_id: str = ""                # numeric Telegram chat/channel id
    bot_token: str = ""              # write-only; stored encrypted
    include_logs: bool = False
    keep: int = 7                    # archives retained on the server
    # f-panel-9: free-form labels delivered WITH the archive so multi-panel
    # operators can tell the chats apart (Telegram caption, 1024-char cap).
    caption: str = ""                # short label, e.g. "Tehran - main panel"
    description: str = ""            # longer note under the caption
    # Wall-clock zone the schedule is read in.  New installs default to
    # Tehran (the operator UI is Persian); a payload saved by an older
    # version — which always meant UTC — is migrated as UTC by the store
    # so an existing 03:00 never silently moves.
    timezone: str = "Asia/Tehran"

    # ---- schedule helpers ---- #
    def normalized(self) -> "BackupServiceSettings":
        schedule = self.schedule if self.schedule in PRESETS else "daily"
        hour = min(23, max(0, int(self.at_hour or 0)))
        minute = min(59, max(0, int(self.at_minute or 0)))
        weekday = min(6, max(0, int(self.weekday or 0)))
        keep = min(365, max(0, int(self.keep or 0)))
        return replace(self, schedule=schedule, at_hour=hour, at_minute=minute,
                       weekday=weekday, keep=keep,
                       timezone=_valid_timezone(self.timezone),
                       cron=(self.cron or "0 3 * * *").strip(),
                       chat_id=str(self.chat_id or "").strip(),
                       bot_token=(self.bot_token or "").strip(),
                       caption=str(self.caption or "").strip()[:_CAPTION_MAX],
                       description=str(self.description or "").strip()[:_DESC_MAX])

    def cron_expression(self) -> str:
        """The effective expression — presets are expanded to cron."""
        if self.schedule == "cron":
            return self.cron or "0 3 * * *"
        if self.schedule == "hourly":
            return f"{self.at_minute} * * * *"
        if self.schedule == "weekly":
            return f"{self.at_minute} {self.at_hour} * * {self.weekday}"
        return f"{self.at_minute} {self.at_hour} * * *"

    def validate(self) -> list[str]:
        problems: list[str] = []
        if self.schedule == "cron":
            parts = (self.cron or "").split()
            if len(parts) != _CRON_FIELDS or not all(_CRON_TOKEN.match(p) for p in parts):
                problems.append(
                    "عبارت cron باید ۵ بخش داشته باشد "
                    f"(cron expression must have {_CRON_FIELDS} fields, got "
                    f"{self.cron!r})")
        # Delivery credentials are NOT required to enable the schedule:
        # without the alert bot the archive is kept locally with a warning.
        if self.chat_id and not self.chat_id.lstrip("-").isdigit():
            problems.append("شناسهٔ چت تلگرام باید فقط عدد باشد "
                            "(Telegram chat id must be numeric)")
        if len(self.caption) > _CAPTION_MAX or len(self.description) > _DESC_MAX:
            problems.append(
                f"caption must be <= {_CAPTION_MAX} and description "
                f"<= {_DESC_MAX} characters (Telegram caption limit)")
        return problems

    has_stored_token: bool = False   # set by the store; never persisted

    def tzinfo(self):
        from zoneinfo import ZoneInfo

        try:
            return ZoneInfo(_valid_timezone(self.timezone))
        except Exception:  # noqa: BLE001 - tzdata missing: never crash
            return timezone.utc

    def next_run_at(self, now: datetime | None = None) -> float | None:
        """Next due time for simple presets (cron is checked by the job).

        Read in the configured zone: "daily 03:00" means 03:00 Tehran
        wall-clock, whatever the server clock says.
        """
        if not self.enabled or self.schedule == "cron":
            return None  # cron is evaluated by the job tick, not previewed
        now = (now or datetime.now(timezone.utc)).astimezone(self.tzinfo())
        if self.schedule == "hourly":
            nxt = (now + timedelta(hours=1)).replace(minute=self.at_minute,
                                                     second=0, microsecond=0)
        elif self.schedule == "weekly":
            nxt = now.replace(hour=self.at_hour, minute=self.at_minute,
                              second=0, microsecond=0)
            days = (self.weekday - now.weekday()) % 7
            nxt += timedelta(days=days)
            if nxt <= now:
                nxt += timedelta(days=7)
        else:  # daily
            nxt = now.replace(hour=self.at_hour, minute=self.at_minute,
                              second=0, microsecond=0)
            if nxt <= now:
                nxt += timedelta(days=1)
        return nxt.timestamp()

    # ---- presentation ---- #
    def public_dict(self) -> dict[str, Any]:
        """What the UI may see — the token is masked, never revealed."""
        token = (self.bot_token or "").strip()
        masked = ""
        if token:
            head = token.split(":", 1)[0] if ":" in token else token[:4]
            masked = f"{head}:••••••••"
        return {
            "enabled": self.enabled,
            "schedule": self.schedule,
            "cron": self.cron_expression(),
            "at_hour": self.at_hour,
            "at_minute": self.at_minute,
            "weekday": self.weekday,
            "chat_id": self.chat_id,
            "bot_token": masked,
            "has_token": bool(token),
            "include_logs": self.include_logs,
            "keep": self.keep,
            "caption": self.caption,
            "description": self.description,
            "timezone": _valid_timezone(self.timezone),
            "next_run_at": self.next_run_at(),
            "telegram_max_bytes": TELEGRAM_MAX_BYTES,
        }


@dataclass
class BackupRunState:
    last_run_at: float | None = None
    last_status: str = ""            # ok | failed | skipped
    last_size_bytes: int = 0
    last_archive: str = ""
    last_error: str = ""
    delivered: bool = False
    # Persian, operator-facing: kept-locally / too-big-for-Telegram notes.
    last_warning: str = ""
    delivery_source: str = ""        # alert_bot | backup_bot | none
    integrity_ok: bool | None = None
    archive_sha256: str = ""
    # Epoch of the schedule minute this run answered — the job's
    # double-fire guard (a manual run never sets it).
    last_scheduled_for: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"last_run_at": self.last_run_at, "last_status": self.last_status,
                "last_size_bytes": self.last_size_bytes,
                "last_archive": self.last_archive, "last_error": self.last_error,
                "delivered": self.delivered, "last_warning": self.last_warning,
                "delivery_source": self.delivery_source,
                "integrity_ok": self.integrity_ok,
                "archive_sha256": self.archive_sha256,
                "last_scheduled_for": self.last_scheduled_for}


# --------------------------------------------------------------------------- #
# store
# --------------------------------------------------------------------------- #
class SQLBackupServiceStore:
    """Settings + run state in the shared key/value settings table.

    The bot token is sealed with the deployment cipher; the row keeps a flag so
    validation can tell "no token" from "token present but not shown".
    """

    def __init__(self, session_factory, cipher) -> None:
        self._sf = session_factory
        self._cipher = cipher

    # -- internals -- #
    def _get_row(self, s):
        from app.persistence.models import SettingModel

        return s.get(SettingModel, SETTINGS_KEY)

    def _seal(self, token: str) -> str:
        """Encrypt the token; an empty token stores nothing at all."""
        if not token or self._cipher is None:
            return ""
        try:
            return self._cipher.encrypt_json({"token": token}, aad=_AAD)
        except Exception:  # noqa: BLE001 - never block configuration on crypto
            logger.error("backup service: could not seal the bot token")
            return ""

    def _open(self, sealed: str) -> str:
        if not sealed or self._cipher is None:
            return ""
        try:
            return str(self._cipher.decrypt_json(sealed, aad=_AAD).get("token") or "")
        except Exception:  # noqa: BLE001 - a rotated key must not crash the panel
            return ""

    # -- public API -- #
    def load(self) -> tuple[BackupServiceSettings, BackupRunState]:
        from app.persistence.models import SettingModel

        with self._sf() as s:
            row = s.get(SettingModel, SETTINGS_KEY)
            payload = dict(row.value_json or {}) if row else {}
        settings = BackupServiceSettings(
            enabled=bool(payload.get("enabled", False)),
            schedule=str(payload.get("schedule", "daily")),
            cron=str(payload.get("cron", "0 3 * * *")),
            at_hour=int(payload.get("at_hour", 3) or 0),
            at_minute=int(payload.get("at_minute", 0) or 0),
            weekday=int(payload.get("weekday", 0) or 0),
            chat_id=str(payload.get("chat_id", "") or ""),
            include_logs=bool(payload.get("include_logs", False)),
            keep=int(payload.get("keep", 7) or 0),
            caption=str(payload.get("caption", "") or ""),
            description=str(payload.get("description", "") or ""),
            # Older payloads have no zone and always meant UTC; a payload
            # holding only run state was never configured, so it takes the
            # Tehran default like a fresh install.
            timezone=str(payload.get("timezone") or (
                "UTC" if any(k in payload for k in
                             ("enabled", "schedule", "at_hour", "chat_id",
                              "bot_token_enc"))
                else DEFAULT_TIMEZONE)),
        ).normalized()
        settings.bot_token = self._open(str(payload.get("bot_token_enc", "") or ""))
        settings.has_stored_token = bool(settings.bot_token)
        state = BackupRunState(**{
            k: v for k, v in (payload.get("state") or {}).items()
            if k in BackupRunState().__dict__})
        return settings, state

    def save(self, settings: BackupServiceSettings) -> BackupServiceSettings:
        from app.persistence.models import SettingModel

        settings = settings.normalized()
        with self._sf() as s:
            row = self._get_row(s)
            payload = dict(row.value_json or {}) if row else {}
            previous_token = self._open(str(payload.get("bot_token_enc", "") or ""))
            # An empty token in the payload means "keep the stored one" — the UI
            # never receives the real value, so it cannot echo it back.  The
            # masked placeholder the UI does receive ("999:••••") must also
            # mean keep: saving an untouched form used to overwrite the
            # real legacy token with its own mask.
            incoming = settings.bot_token or ""
            if "•" in incoming:
                incoming = ""
            token = incoming or previous_token
            payload.update({
                "enabled": settings.enabled,
                "schedule": settings.schedule,
                "cron": settings.cron,
                "at_hour": settings.at_hour,
                "at_minute": settings.at_minute,
                "weekday": settings.weekday,
                "chat_id": settings.chat_id,
                "include_logs": settings.include_logs,
                "keep": settings.keep,
                "caption": settings.caption,
                "description": settings.description,
                "timezone": settings.timezone,
                "bot_token_enc": self._seal(token),
            })
            if row is None:
                s.add(SettingModel(key=SETTINGS_KEY, value_json=payload))
            else:
                row.value_json = payload
            s.commit()
        saved = replace(settings, bot_token=token)
        saved.has_stored_token = bool(token)
        return saved

    def save_state(self, state: BackupRunState) -> None:
        from app.persistence.models import SettingModel

        with self._sf() as s:
            row = self._get_row(s)
            payload = dict(row.value_json or {}) if row else {}
            payload["state"] = state.to_dict()
            if row is None:
                s.add(SettingModel(key=SETTINGS_KEY, value_json=payload))
            else:
                row.value_json = payload
            s.commit()


# --------------------------------------------------------------------------- #
# delivery
# --------------------------------------------------------------------------- #
def delivery_caption(settings: "BackupServiceSettings", created_utc: str,
                     size_bytes: int, *, sha256: str = "") -> str:
    """The Telegram caption: operator label + when/size/integrity proof.

    Persian first (the operator reads it on their phone at 3 AM); the
    SHA-256 prefix lets them match the file in Telegram to the archive
    the panel recorded, and the integrity line states the checksum
    verification that ran before upload.
    """
    when = str(created_utc)
    for fmt in ("%Y%m%d-%H%M%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            moment = datetime.strptime(
                str(created_utc).replace("Z", ""), fmt).replace(
                    tzinfo=timezone.utc).astimezone(settings.tzinfo())
            when = moment.strftime("%Y-%m-%d %H:%M")
            break
        except (ValueError, TypeError):
            continue
    zone = "تهران" if settings.timezone == "Asia/Tehran" else settings.timezone
    lines = [part for part in (settings.caption, settings.description) if part]
    lines.append(f"🗄 پشتیبان پنل — {when} ({zone})")
    lines.append(f"حجم: {size_bytes // 1024} KB · سلامت فایل: ✅ بررسی شد")
    if sha256:
        lines.append(f"SHA-256: {sha256[:16]}…")
    lines.append("برای بازگردانی: تنظیمات ← پشتیبان‌گیری و بازگردانی ← بازگردانی")
    return "\n".join(lines)[:1024]


# Persian operator warnings (shown in Settings, recorded in run state).
WARN_NO_BOT = (
    "ربات هشدار پیکربندی نشده است؛ پشتیبان ساخته و روی سرور نگه داشته شد، "
    "ولی به تلگرام ارسال نشد. برای ارسال خودکار: تنظیمات ← عمومی ← "
    "«ربات هشدار (تلگرام)» را فعال کنید.")
WARN_TOO_BIG = (
    "حجم پشتیبان از سقف ۵۰ مگابایتی تلگرام بیشتر است؛ فایل روی سرور نگه "
    "داشته شد و از همین صفحه قابل دانلود است، ولی به تلگرام ارسال نشد.")


def _sanitize(text: Any, token: str = "") -> str:
    """Token-free error text — a bot URL embeds the token in its path."""
    out = str(text or "")
    if token:
        out = out.replace(token, "***")
    return re.sub(r"bot\d{5,}:[A-Za-z0-9_-]{10,}", "bot***", out)[:500]


@dataclass
class DeliveryTarget:
    source: str                      # alert_bot | backup_bot | none
    token: str = ""
    chat_id: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.token and self.chat_id)

    def public_dict(self) -> dict[str, Any]:
        return {"source": self.source, "configured": self.configured,
                "chat_id": self.chat_id if self.configured else ""}


def resolve_delivery(runtime, settings: "BackupServiceSettings") -> DeliveryTarget:
    """Where a scheduled archive goes.

    The alert bot wins — one bot, one chat, configured once in Settings.
    It must be enabled with token + chat (a disabled alert bot means the
    operator does not want panel messages).  A legacy dedicated backup
    bot saved by an older version is the fallback; with neither, the
    caller keeps the archive locally and warns.
    """
    session_factory = getattr(runtime, "session_factory", None)
    cipher = getattr(runtime, "cipher", None)
    if session_factory is not None and cipher is not None:
        try:
            from app.platform import alert_bot

            cfg = alert_bot.load_settings(session_factory)
            token = alert_bot.decrypt_token(cipher, cfg)
            chat_id = str(cfg.get("chat_id") or "").strip()
            if cfg.get("enabled") and token and chat_id:
                return DeliveryTarget("alert_bot", token, chat_id)
        except Exception:  # noqa: BLE001 - fall through to legacy/local
            logger.warning("backup service: alert-bot config unreadable")
    if settings.bot_token and settings.chat_id:
        return DeliveryTarget("backup_bot", settings.bot_token,
                              settings.chat_id)
    return DeliveryTarget("none")


def send_to_telegram(token: str, chat_id: str, path: Path, *,
                     caption: str = "") -> dict[str, Any]:
    """Upload one archive; returns Telegram's answer or a raised error."""
    if not token or not chat_id:
        raise BackupServiceError("Telegram is not configured (token or chat id missing)")
    url = f"{_TELEGRAM_API}/bot{token}/sendDocument"
    try:
        with path.open("rb") as handle:
            response = requests.post(
                url, data={"chat_id": chat_id, "caption": caption},
                files={"document": (path.name, handle)}, timeout=300)
    except Exception as exc:  # noqa: BLE001 - re-raised token-free
        raise BackupServiceError(
            f"Telegram unreachable: {_sanitize(exc, token)}") from None
    try:
        payload = response.json()
    except ValueError:  # pragma: no cover - transport-level surprise
        payload = {"ok": False, "description": response.text[:400]}
    if response.status_code >= 400 or not payload.get("ok"):
        raise BackupServiceError(
            "Telegram rejected the upload: "
            + _sanitize(payload.get('description', response.reason), token))
    return payload


def cron_matches(expression: str, now: datetime | None = None) -> bool:
    """Minimal 5-field cron match (minute hour dom month dow).

    Supports ``*``, ``*/n`` steps, ranges and lists — the shapes an operator
    actually writes. Anything else is rejected by :meth:`validate`, not here.
    """
    now = now or datetime.now(timezone.utc)
    parts = (expression or "").split()
    if len(parts) != _CRON_FIELDS:
        return False
    # cron's weekday starts at Sunday (0); Python's weekday() starts at Monday
    dow = (now.weekday() + 1) % 7
    fields = ((parts[0], now.minute, 0, 59),
              (parts[1], now.hour, 0, 23),
              (parts[2], now.day, 1, 31),
              (parts[3], now.month, 1, 12),
              (parts[4], dow, 0, 6))
    for spec, value, low, high in fields:
        if not _field_matches(spec, value, low, high):
            # cron accepts 7 as Sunday as well as 0
            if not (low == 0 and high == 6 and value == 0
                    and _field_matches(spec, 7, low, 7)):
                return False
    return True


def _field_matches(spec: str, value: int, low: int, high: int) -> bool:
    for chunk in (spec or "*").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        step = 1
        if "/" in chunk:
            chunk, _, step_text = chunk.partition("/")
            try:
                step = max(1, int(step_text))
            except ValueError:
                return False
        if chunk == "*":
            start, end = low, high
        elif "-" in chunk:
            try:
                left, _, right = chunk.partition("-")
                start, end = int(left), int(right)
            except ValueError:
                return False
        else:
            try:
                start = end = int(chunk)
            except ValueError:
                return False
        if start <= value <= end and (value - start) % step == 0:
            return True
    return False


def test_token(token: str, chat_id: str) -> dict[str, Any]:
    """Send a one-line probe so the operator knows delivery works *now*."""
    if not token:
        raise BackupServiceError("no bot token configured")
    try:
        response = requests.post(
            f"{_TELEGRAM_API}/bot{token}/sendMessage",
            data={"chat_id": chat_id,
                  "text": "✅ پیام آزمایشی پشتیبان‌گیری خودکار پنل — "
                          "ارسال پشتیبان به همین چت انجام می‌شود."},
            timeout=30)
    except Exception as exc:  # noqa: BLE001 - re-raised token-free
        raise BackupServiceError(
            f"Telegram unreachable: {_sanitize(exc, token)}") from None
    try:
        payload = response.json()
    except ValueError:  # pragma: no cover
        payload = {"ok": False, "description": response.text[:400]}
    if response.status_code >= 400 or not payload.get("ok"):
        raise BackupServiceError(
            "Telegram rejected the test: "
            + _sanitize(payload.get('description', response.reason), token))
    return {"ok": True, "chat": (payload.get("result") or {}).get("chat", {})}


# --------------------------------------------------------------------------- #
# run
# --------------------------------------------------------------------------- #
def run_once(runtime, *, scheduled_for: float | None = None) -> dict[str, Any]:
    """Build, verify, prune, deliver one archive. Job + API entry point.

    Order is the contract: create → integrity-verify against the
    manifest checksums (a corrupt archive is reported failed and never
    delivered) → retention prune (independent of delivery outcome,
    f-backprune-1) → deliver via the alert bot (legacy backup bot as
    fallback), or keep locally with a Persian warning when no bot is
    configured / the archive exceeds Telegram's 50 MB limit.
    """
    store = getattr(runtime, "backup_service", None)
    if store is None:
        return {"ok": False, "error": "backup service is not initialised"}
    settings, state = store.load()
    data_dir = _data_dir(runtime)
    started = time.time()
    if scheduled_for is not None:
        state.last_scheduled_for = scheduled_for
    try:
        artifact = backup_store.create(
            data_dir=data_dir,
            database_url=getattr(runtime, "database_url", None),
            legacy_database_url=_legacy_url(runtime),
            panel_version=getattr(runtime, "version", "") or "",
            include_logs=settings.include_logs,
        )
    except Exception as exc:  # noqa: BLE001 — a failed backup must be reported
        state.last_run_at = started
        state.last_status = "failed"
        state.last_error = f"archive: {exc}"
        state.last_warning = ""
        state.delivered = False
        state.integrity_ok = None
        store.save_state(state)
        logger.error(f"backup service: archive failed — {exc}")
        return {"ok": False, "error": str(exc)}

    path = backup_store.path_for(artifact.name, data_dir)
    state.last_run_at = started
    state.last_size_bytes = artifact.size_bytes
    state.last_archive = artifact.name
    state.last_error = ""
    state.last_warning = ""
    state.delivered = False

    # Integrity: every manifest entry present, exact size, exact SHA-256.
    try:
        verification = backup_store.verify(path)
    except Exception as exc:  # noqa: BLE001 - unreadable = failed, honestly
        verification = {"ok": False, "problems": [str(exc)],
                        "archive_sha256": ""}
    state.integrity_ok = bool(verification.get("ok"))
    state.archive_sha256 = str(verification.get("archive_sha256") or "")

    # Retention before any delivery outcome (see module history: an
    # early return above the 50 MB gate once kept every archive forever).
    pruned: list[str] = []
    if settings.keep:
        pruned = backup_store.prune(settings.keep, data_dir)
        if pruned:
            logger.info(f"backup service: pruned {len(pruned)} old archive(s)")

    base = {"archive": artifact.name, "bytes": artifact.size_bytes,
            "integrity_ok": state.integrity_ok,
            "sha256": state.archive_sha256, "pruned": pruned}

    if not state.integrity_ok:
        state.last_status = "failed"
        state.delivery_source = "none"
        state.last_error = (
            "integrity check failed: "
            + "; ".join(verification.get("problems") or [])[:400])
        state.last_warning = (
            "بررسی سلامت فایل پشتیبان رد شد؛ فایل روی سرور نگه داشته شد "
            "ولی به تلگرام ارسال نشد. جزئیات در گزارش پنل است.")
        store.save_state(state)
        logger.error(f"backup service: {state.last_error}")
        return {"ok": False, "delivered": False, "error": state.last_error,
                "warning": state.last_warning, **base}

    state.last_status = "ok"
    target = resolve_delivery(runtime, settings)
    state.delivery_source = target.source

    if not target.configured:
        state.last_warning = WARN_NO_BOT
        store.save_state(state)
        logger.warning("backup service: no delivery bot configured; "
                       "archive kept locally")
        return {"ok": True, "delivered": False, "reason": WARN_NO_BOT,
                "warning": WARN_NO_BOT, "delivery_source": "none", **base}

    if path.stat().st_size > TELEGRAM_MAX_BYTES:
        state.last_warning = WARN_TOO_BIG
        state.last_error = (
            f"archive is {path.stat().st_size // (1024 * 1024)} MB — above "
            f"Telegram's {TELEGRAM_MAX_BYTES // (1024 * 1024)} MB limit")
        store.save_state(state)
        logger.warning(f"backup service: {state.last_error}")
        return {"ok": True, "delivered": False, "reason": WARN_TOO_BIG,
                "warning": WARN_TOO_BIG,
                "delivery_source": target.source, **base}

    try:
        send_to_telegram(target.token, target.chat_id, path,
                         caption=delivery_caption(
                             settings, artifact.created_utc,
                             artifact.size_bytes,
                             sha256=state.archive_sha256))
        state.delivered = True
    except Exception as exc:  # noqa: BLE001
        state.delivered = False
        state.last_error = f"telegram: {_sanitize(exc, target.token)}"
        state.last_warning = (
            "پشتیبان ساخته و روی سرور نگه داشته شد، ولی ارسال به تلگرام "
            "ناموفق بود. تنظیمات ربات هشدار را بررسی کنید.")
        logger.error(f"backup service: delivery failed — {state.last_error}")

    store.save_state(state)
    return {"ok": True, "delivered": state.delivered,
            "error": state.last_error, "warning": state.last_warning,
            "delivery_source": target.source, **base}


def _data_dir(runtime) -> str:
    url = getattr(runtime, "database_url", "") or ""
    if url.startswith("sqlite:///"):
        return str(Path(url[10:]).parent)
    return "/var/lib/zagros"


def _legacy_url(runtime) -> str | None:
    import os

    from app.dbmerge import effective_legacy_url
    return effective_legacy_url(os.environ.get("SQLALCHEMY_DATABASE_URL"))


async def run_once_async(runtime) -> dict[str, Any]:
    return await asyncio.to_thread(run_once, runtime)
