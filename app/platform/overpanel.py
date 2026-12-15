"""Over-Panel gap programme: the capabilities the study found missing.

One tidy home for the nine sections (see OVER-PANEL-LEDGER.md):

1. live subscription-page design + per-reseller sub branding
2. per-section domains (panel/subscription/sales/bot) + IP certificate
3. auto-ban extras (enable switch, whitelist, repeat-offender escalation)
   — enforcement itself lives in :mod:`app.platform.ip_limits`
4. WireGuard/AmneziaWG watchdog self-heal, scheduled Geo update,
   BBR toggle, built-in speedtest
5. (CLI menu is a host script, not panel code)
6. optional PostgreSQL: status + SQLite→PostgreSQL data migration
7. gaming tunnel studio data (servers + live ping/port tests)
8. (sales-panel support page lives in the sales bundle)
9. anti-spoofing egress control — DEFAULT OFF, defensive only: drop
   outbound packets whose source address is not one of this server's
   own (or, on the forward path, a public address that is not ours).
   Nothing here generates or tests spoofed traffic.

Everything is settings-KV backed (no schema migration), validated at
the edge, and every host-touching operation goes through an injectable
runner so unit tests never touch the real firewall/sysctl.
"""
from __future__ import annotations

import html
import ipaddress
import logging
import re
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field, field_validator

logger = logging.getLogger(__name__)

Runner = Callable[..., subprocess.CompletedProcess]


def _run(argv: list[str], *, timeout: int = 30, input_text: str | None = None):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout, input=input_text)


def _kv_load(runtime, key: str, default):
    from app.platform.settings_kv import load
    return load(runtime.session_factory, key, default)


def _kv_save(runtime, key: str, value):
    from app.platform.settings_kv import save
    return save(runtime.session_factory, key, value)


# --------------------------------------------------------------------- #
# 1. subscription-page live design + reseller branding
# --------------------------------------------------------------------- #

_HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_ASSET_RE = re.compile(r"^(https?://|data:image/(png|jpeg|webp|svg\+xml);)", re.I)


class SubDesign(BaseModel):
    """Operator design for the built-in subscription page (no HTML needed)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    brand: str | None = Field(default=None, max_length=64)
    accent_color: str | None = None
    background: str = Field(default="navy", pattern="^(navy|dark|light)$")
    banner_text: str | None = Field(default=None, max_length=300)
    banner_url: str | None = Field(default=None, max_length=500)
    logo_url: str | None = None
    footer_text: str | None = Field(default=None, max_length=300)
    support_url: str | None = Field(default=None, max_length=500)
    support_label: str | None = Field(default=None, max_length=64)
    show_qr: bool = True
    show_configs: bool = True
    rounded: int = Field(default=14, ge=0, le=32)

    @field_validator("accent_color")
    @classmethod
    def _accent(cls, v):
        if v is None or not str(v).strip():
            return None
        v = str(v).strip()
        if not _HEX_RE.match(v):
            raise ValueError("accent_color must be #rrggbb")
        return v.lower()

    @field_validator("logo_url")
    @classmethod
    def _logo(cls, v):
        if v is None or not str(v).strip():
            return None
        v = str(v).strip()
        if len(v) > 400_000 or not _ASSET_RE.match(v):
            raise ValueError("logo must be an http(s) URL or data:image/* URI")
        return v

    @field_validator("banner_url", "support_url")
    @classmethod
    def _url(cls, v):
        if v is None or not str(v).strip():
            return None
        v = str(v).strip()
        if not re.match(r"^(https?://|tg://|mailto:)", v, re.I):
            raise ValueError("url must start with https://, http://, tg:// or mailto:")
        return v

    @field_validator("brand", "banner_text", "footer_text", "support_label")
    @classmethod
    def _text(cls, v):
        if v is None:
            return None
        v = str(v).strip()
        return v or None


DESIGN_KEY = "sub_design"
RESELLER_BRANDING_KEY = "sub_reseller_branding"


def load_design(runtime) -> SubDesign:
    raw = _kv_load(runtime, DESIGN_KEY, {}) or {}
    try:
        return SubDesign.model_validate(raw)
    except Exception as exc:  # noqa: BLE001
        logger.warning("sub design row invalid, serving defaults: %s", exc)
        return SubDesign()


def save_design(runtime, design: SubDesign) -> SubDesign:
    _kv_save(runtime, DESIGN_KEY, design.model_dump(mode="json"))
    return design


def load_reseller_branding(runtime) -> dict[str, dict]:
    raw = _kv_load(runtime, RESELLER_BRANDING_KEY, {}) or {}
    return raw if isinstance(raw, dict) else {}


def save_reseller_branding(runtime, admin_id: int,
                           design: SubDesign | None) -> dict[str, dict]:
    """Set (or clear, with None) one reseller's subscription branding."""
    all_rows = load_reseller_branding(runtime)
    if design is None:
        all_rows.pop(str(int(admin_id)), None)
    else:
        row = design.model_dump(mode="json")
        row["enabled"] = True
        all_rows[str(int(admin_id))] = row
    _kv_save(runtime, RESELLER_BRANDING_KEY, all_rows)
    return all_rows


def effective_design(runtime, admin_id: int | None) -> SubDesign:
    """Reseller branding wins over the panel design, per set field."""
    base = load_design(runtime)
    if admin_id is None:
        return base
    raw = load_reseller_branding(runtime).get(str(int(admin_id)))
    if not raw:
        return base
    try:
        over = SubDesign.model_validate(raw)
    except Exception:  # noqa: BLE001
        return base
    merged = base.model_dump()
    for key, value in over.model_dump().items():
        if value is not None:
            merged[key] = value
    merged["enabled"] = True
    return SubDesign.model_validate(merged)


_BG = {
    "navy": ("#060d1f", "#0d1b36", "#e8eefc", "#93a5c9"),
    "dark": ("#0b0e14", "#151a24", "#e6e9f0", "#8b93a5"),
    "light": ("#eef2f9", "#ffffff", "#14213d", "#5a6b8c"),
}


def inject_design(page_html: str, design: SubDesign) -> str:
    """Apply the live design to a rendered subscription page.

    Pure string surgery on OUR OWN built-in page markup (and harmless on
    operator templates): a style block overriding the page tokens, an
    optional banner under the header, logo/brand swap, footer text and
    show/hide of QR/config blocks. All operator text is HTML-escaped;
    when the design is disabled the page is returned byte-identical.
    """
    if not design.enabled:
        return page_html
    bg, card, text, muted = _BG.get(design.background, _BG["navy"])
    accent = design.accent_color or "#2f7df6"
    css = (
        "<style id=\"zagros-sub-design\">"
        f":root{{--bg:{bg};--card:{card};--text:{text};--muted:{muted};"
        f"--accent:{accent};--brand:{accent}}}"
        f"body{{background:{bg}!important;color:{text}}}"
        f".card,.section,.config{{background:{card};border-radius:{design.rounded}px}}"
        f"a{{color:{accent}}}"
        ".zagros-banner{display:block;margin:14px 0;padding:14px 16px;"
        f"border-radius:{design.rounded}px;background:linear-gradient(135deg,{accent},#123a7a);"
        "color:#fff;font-weight:700;text-decoration:none;text-align:center}"
        ".zagros-logo{height:34px;width:auto;vertical-align:middle;margin-inline-end:8px}"
        + ("" if design.show_qr else ".qr,canvas.qr,[data-qr]{display:none!important}")
        + ("" if design.show_configs else ".configs,.config-list{display:none!important}")
        + "</style>"
    )
    out = page_html
    if "</head>" in out:
        out = out.replace("</head>", css + "</head>", 1)
    else:
        out = css + out
    if design.banner_text:
        banner = html.escape(design.banner_text)
        if design.banner_url:
            banner = (f'<a class="zagros-banner" href="{html.escape(design.banner_url, quote=True)}" '
                      f'rel="noopener">{banner}</a>')
        else:
            banner = f'<div class="zagros-banner">{banner}</div>'
        # under the header when we can find it, else at the top of body
        m = re.search(r'(<div class="header">.*?</div>)', out, re.S)
        if m:
            out = out[:m.end()] + banner + out[m.end():]
        elif "<body>" in out:
            out = out.replace("<body>", "<body>" + banner, 1)
    if design.logo_url:
        img = (f'<img class="zagros-logo" alt="" '
               f'src="{html.escape(design.logo_url, quote=True)}">')
        out = re.sub(r'(<div class="brand">)', r"\1" + img.replace("\\", "\\\\"),
                     out, count=1)
    if design.brand:
        out = re.sub(r'(<div class="brand">.*?<span>).*?(</span>)',
                     lambda m: m.group(1) + html.escape(design.brand) + m.group(2),
                     out, count=1, flags=re.S)
        out = re.sub(r"<title>.*?</title>",
                     f"<title>{html.escape(design.brand)}</title>", out, count=1)
    if design.footer_text or design.support_url:
        bits = []
        if design.footer_text:
            bits.append(html.escape(design.footer_text))
        if design.support_url:
            label = html.escape(design.support_label or "پشتیبانی")
            bits.append(f'<a href="{html.escape(design.support_url, quote=True)}" '
                        f'rel="noopener">{label}</a>')
        footer = '<div class="footer">' + " · ".join(bits) + "</div>"
        if '<div class="footer">' in out:
            out = re.sub(r'<div class="footer">.*?</div>', footer, out,
                         count=1, flags=re.S)
        elif "</body>" in out:
            out = out.replace("</body>", footer + "</body>", 1)
    return out


def design_preview_html(design: SubDesign, *, username: str = "sample-user") -> str:
    """A faithful sample subscription page with the design applied."""
    forced = design.model_copy(update={"enabled": True})
    brand = html.escape(forced.brand or "Zagros")
    sample = f"""<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{brand}</title><style>
body{{font-family:Tahoma,system-ui,sans-serif;margin:0;background:#eef2f9;color:#14213d}}
.wrap{{max-width:560px;margin:0 auto;padding:20px 16px 40px}}
.header{{display:flex;justify-content:space-between;align-items:center}}
.brand{{font-weight:800;font-size:20px}}
.card{{background:#fff;border-radius:14px;padding:18px;margin:14px 0;box-shadow:0 4px 18px rgba(10,30,80,.08)}}
.bar{{height:10px;border-radius:99px;background:#dbe5f5;overflow:hidden}}
.bar i{{display:block;height:100%;width:42%;background:#2f7df6}}
.muted{{color:#5a6b8c;font-size:13px}} .footer{{text-align:center;color:#5a6b8c;font-size:13px;margin-top:22px}}
.qr{{width:150px;height:150px;margin:10px auto;background:repeating-conic-gradient(#14213d 0 25%,#fff 0 50%) 0 0/22px 22px;border:8px solid #fff}}
.config{{background:#fff;border-radius:14px;padding:12px 16px;margin:8px 0}}
</style></head><body><div class="wrap">
<div class="header"><div class="brand"><span>{brand}</span></div><span class="muted">اشتراک من</span></div>
<div class="card"><b dir="ltr">{html.escape(username)}</b>
<p class="muted">مصرف: ۴۲ گیگ از ۱۰۰ گیگ · ۱۸ روز مانده</p>
<div class="bar"><i></i></div>
<div class="qr" data-qr></div>
<p class="muted" style="text-align:center">QR لینک اشتراک — اسکن کنید یا لینک را کپی کنید</p></div>
<div class="configs"><div class="config">🇳🇱 هلند — VLESS Reality</div>
<div class="config">🇸🇪 سوئد — Hysteria2</div>
<div class="config">🎮 گیمینگ — AmneziaWG</div></div>
<div class="footer">قدرت‌گرفته از <b>{brand}</b></div>
</div></body></html>"""
    return inject_design(sample, forced)


# --------------------------------------------------------------------- #
# 2. per-section domains + IP certificate
# --------------------------------------------------------------------- #

SECTIONS = ("panel", "subscription", "sales", "bot")
DOMAINS_KEY = "section_domains"


class SectionDomain(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str | None = Field(default=None, max_length=253)
    port: int | None = Field(default=None, ge=1, le=65535)
    scheme: str = Field(default="https", pattern="^(https|http)$")
    note: str | None = Field(default=None, max_length=200)

    @field_validator("domain")
    @classmethod
    def _domain(cls, v):
        if v is None or not str(v).strip():
            return None
        v = str(v).strip().lower().rstrip(".")
        if "://" in v or "/" in v or " " in v or ":" in v:
            raise ValueError("فقط خود دامنه را وارد کنید، بدون https:// و بدون پورت")
        from app.platform import acme
        return acme.validate_domain(v)  # wildcard *. allowed (DNS-01)

    def url(self) -> str | None:
        if not self.domain or self.domain.startswith("*."):
            return None
        default = 443 if self.scheme == "https" else 80
        suffix = f":{self.port}" if self.port and self.port != default else ""
        return f"{self.scheme}://{self.domain}{suffix}"


class SectionDomains(BaseModel):
    model_config = ConfigDict(extra="forbid")
    panel: SectionDomain = Field(default_factory=SectionDomain)
    subscription: SectionDomain = Field(default_factory=SectionDomain)
    sales: SectionDomain = Field(default_factory=SectionDomain)
    bot: SectionDomain = Field(default_factory=SectionDomain)


def load_section_domains(runtime) -> SectionDomains:
    raw = _kv_load(runtime, DOMAINS_KEY, {}) or {}
    try:
        return SectionDomains.model_validate(raw)
    except Exception as exc:  # noqa: BLE001
        logger.warning("section domains row invalid: %s", exc)
        return SectionDomains()


def save_section_domains(runtime, value: SectionDomains) -> SectionDomains:
    _kv_save(runtime, DOMAINS_KEY, value.model_dump(mode="json"))
    return value


def section_domains_view(runtime) -> dict:
    domains = load_section_domains(runtime)
    out = {}
    for name in SECTIONS:
        row = getattr(domains, name)
        out[name] = {**row.model_dump(mode="json"), "url": row.url(),
                     "wildcard": bool(row.domain and row.domain.startswith("*."))}
    return {"sections": out}


def ip_cert_command(ip: str, *, email: str | None = None,
                    staging: bool = False, certbot: str = "certbot") -> list[str]:
    """Let's Encrypt IP certificate (shortlived profile, ~6 days).

    IP SANs are only issued under the ``shortlived`` profile; renewal
    must be frequent, which the existing ACME sweep handles once the
    certificate is registered in the panel store.
    """
    addr = ipaddress.ip_address(ip)  # raises ValueError on garbage
    if not addr.is_global:
        raise ValueError("گواهی IP فقط برای آی‌پی عمومی صادر می‌شود")
    args = [certbot, "certonly", "--standalone", "--non-interactive",
            "--agree-tos", "--preferred-challenges", "http",
            "--http-01-port", "80", "--preferred-profile", "shortlived",
            "-d", str(addr)]
    if staging:
        args.append("--staging")
    args += ["-m", email] if email else ["--register-unsafely-without-email"]
    return args


def issue_ip_certificate(runtime, ip: str, *, email: str | None = None,
                         staging: bool = False, run: Runner = _run) -> dict:
    certbot = shutil.which("certbot")
    if not certbot:
        raise RuntimeError(
            "certbot روی این سرور نیست؛ گواهی IP به certbot با پروفایل "
            "shortlived نیاز دارد (از منوی CLI سرور نصبش کنید)")
    argv = ip_cert_command(ip, email=email, staging=staging, certbot=certbot)
    proc = run(argv, timeout=300)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "")[-800:]
        raise RuntimeError(f"صدور گواهی IP ناموفق بود: {tail}")
    return {"ip": str(ipaddress.ip_address(ip)), "staging": staging,
            "profile": "shortlived", "valid_days": 6,
            "message_fa": "گواهی IP صادر شد (اعتبار حدود ۶ روز؛ تمدید خودکار "
                          "از بخش گواهی‌ها انجام می‌شود)"}


# --------------------------------------------------------------------- #
# 3. auto-ban extras (enforcement: ip_limits)
# --------------------------------------------------------------------- #

def autoban_extras(raw: dict | None) -> dict:
    raw = raw or {}
    whitelist = []
    for item in raw.get("whitelist") or []:
        try:
            whitelist.append(str(ipaddress.ip_network(str(item), strict=False)))
        except ValueError:
            continue
    return {
        "enabled": bool(raw.get("enabled", True)),
        "whitelist": whitelist,
        "escalation_enabled": bool(raw.get("escalation_enabled", True)),
        "escalation_multiplier": max(1, min(10, int(
            raw.get("escalation_multiplier") or 2))),
        "escalation_window_days": max(1, min(90, int(
            raw.get("escalation_window_days") or 7))),
        "escalation_max_minutes": max(15, min(60 * 24 * 30, int(
            raw.get("escalation_max_minutes") or 60 * 24))),
    }


def ip_whitelisted(ip: str, whitelist: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in whitelist:
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def escalated_minutes(base_minutes: int, prior_bans: int, extras: dict) -> int:
    """fail2ban-style: each repeat offence inside the window multiplies."""
    if not extras.get("escalation_enabled") or prior_bans <= 0:
        return int(base_minutes)
    minutes = int(base_minutes) * (
        int(extras["escalation_multiplier"]) ** min(prior_bans, 6))
    return min(minutes, int(extras["escalation_max_minutes"]))


# --------------------------------------------------------------------- #
# 4. watchdog / geo schedule / BBR / speedtest
# --------------------------------------------------------------------- #

WATCHDOG_KEY = "core_watchdog"
WATCHDOG_CORES = ("wireguard", "amneziawg")
GEO_KEY = "geo_schedule"
GEO_SOURCES = {
    "geoip.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    "geosite.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
    "geoip-ir.dat": "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geoip.dat",
    "geosite-ir.dat": "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geosite.dat",
    "geoip-ru.dat": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat",
    "geosite-ru.dat": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat",
}


def load_watchdog(runtime) -> dict:
    raw = _kv_load(runtime, WATCHDOG_KEY, {}) or {}
    cores = [c for c in (raw.get("cores") or list(WATCHDOG_CORES))
             if isinstance(c, str) and c]
    return {
        "enabled": bool(raw.get("enabled", True)),
        "interval_seconds": max(30, min(3600, int(
            raw.get("interval_seconds") or 180))),
        "cores": cores,
        "max_restarts_per_hour": max(1, min(60, int(
            raw.get("max_restarts_per_hour") or 6))),
        "history": list(raw.get("history") or [])[-50:],
        "last_check_at": raw.get("last_check_at"),
    }


def save_watchdog(runtime, patch: dict) -> dict:
    current = load_watchdog(runtime)
    for key in ("enabled", "interval_seconds", "cores",
                "max_restarts_per_hour"):
        if key in patch and patch[key] is not None:
            current[key] = patch[key]
    _kv_save(runtime, WATCHDOG_KEY, current)
    return load_watchdog(runtime)


async def watchdog_once(runtime, *, force: bool = False) -> dict:
    """Restart enabled WG/AWG cores that are verifiably down.

    Only cores the operator left ENABLED are healed (a deliberately
    stopped core stays stopped), with a per-core hourly restart cap so
    a crash-looping core is reported, not hammered.
    """
    settings = load_watchdog(runtime)
    now = datetime.now(timezone.utc)
    result = {"checked": [], "restarted": [], "skipped": [], "at": now.isoformat()}
    if not settings["enabled"] and not force:
        result["skipped"].append("watchdog disabled")
        return result
    history = settings["history"]
    for core_id in settings["cores"]:
        try:
            if core_id not in runtime.core_manager.list_cores():
                result["skipped"].append(f"{core_id}: not installed")
                continue
            if not runtime.core_manager.is_enabled(core_id):
                result["skipped"].append(f"{core_id}: disabled by operator")
                continue
            status = await runtime.core_manager.status(core_id, fresh=True)
            state = str(getattr(status.state, "value", status.state))
            result["checked"].append({"core": core_id, "state": state})
            if state == "running":
                continue
            recent = [h for h in history if h.get("core") == core_id
                      and h.get("action") == "restart"
                      and _within_hour(h.get("at"), now)]
            if len(recent) >= settings["max_restarts_per_hour"]:
                result["skipped"].append(
                    f"{core_id}: restart cap reached "
                    f"({settings['max_restarts_per_hour']}/hour)")
                history.append({"core": core_id, "action": "cap",
                                "at": now.isoformat(), "state": state})
                continue
            await runtime.core_manager.restart_core(core_id)
            after = await runtime.core_manager.status(core_id, fresh=True)
            after_state = str(getattr(after.state, "value", after.state))
            history.append({"core": core_id, "action": "restart",
                            "at": now.isoformat(), "from_state": state,
                            "to_state": after_state})
            result["restarted"].append(
                {"core": core_id, "from": state, "to": after_state})
            logger.warning("watchdog restarted %s (%s -> %s)",
                           core_id, state, after_state)
        except Exception as exc:  # noqa: BLE001 — one core must not blind others
            result["skipped"].append(f"{core_id}: {type(exc).__name__}: {exc}")
            history.append({"core": core_id, "action": "error",
                            "at": now.isoformat(), "error": str(exc)[:300]})
    settings["history"] = history[-50:]
    settings["last_check_at"] = now.isoformat()
    _kv_save(runtime, WATCHDOG_KEY, settings)
    return result


def _within_hour(iso: str | None, now: datetime) -> bool:
    if not iso:
        return False
    try:
        then = datetime.fromisoformat(iso)
    except ValueError:
        return False
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    return 0 <= (now - then).total_seconds() < 3600


def load_geo_schedule(runtime) -> dict:
    raw = _kv_load(runtime, GEO_KEY, {}) or {}
    sources = [s for s in (raw.get("sources") or ["geoip.dat", "geosite.dat"])
               if s in GEO_SOURCES]
    return {
        "enabled": bool(raw.get("enabled", False)),
        "interval_hours": max(1, min(24 * 30, int(
            raw.get("interval_hours") or 24))),
        "sources": sources or ["geoip.dat", "geosite.dat"],
        "last_run_at": raw.get("last_run_at"),
        "last_result": raw.get("last_result"),
        "available_sources": sorted(GEO_SOURCES),
    }


def save_geo_schedule(runtime, patch: dict) -> dict:
    current = load_geo_schedule(runtime)
    for key in ("enabled", "interval_hours", "sources"):
        if key in patch and patch[key] is not None:
            current[key] = patch[key]
    current.pop("available_sources", None)
    _kv_save(runtime, GEO_KEY, current)
    return load_geo_schedule(runtime)


def geo_update(runtime, *, fetcher=None) -> dict:
    """Download the selected geo databases atomically (size-verified)."""
    import hashlib
    import os
    from pathlib import Path

    from app.platform.activity_api import _geo_dir

    schedule = load_geo_schedule(runtime)
    directory = Path(_geo_dir(runtime))
    directory.mkdir(parents=True, exist_ok=True)
    results = {}
    for name in schedule["sources"]:
        url = GEO_SOURCES[name]
        try:
            if fetcher is not None:
                blob = fetcher(url)
            else:
                import urllib.request
                req = urllib.request.Request(
                    url, headers={"User-Agent": "zagros-panel"})
                with urllib.request.urlopen(req, timeout=120) as resp:
                    blob = resp.read()
            if len(blob) < 10_000:
                raise ValueError(f"downloaded file too small ({len(blob)} bytes)")
            tmp = directory / (name + ".tmp")
            tmp.write_bytes(blob)
            os.replace(tmp, directory / name)
            results[name] = {"ok": True, "bytes": len(blob),
                             "sha256": hashlib.sha256(blob).hexdigest()[:16]}
        except Exception as exc:  # noqa: BLE001 — per-file honesty
            results[name] = {"ok": False, "error": str(exc)[:300]}
    schedule["last_run_at"] = datetime.now(timezone.utc).isoformat()
    schedule["last_result"] = results
    schedule.pop("available_sources", None)
    _kv_save(runtime, GEO_KEY, schedule)
    return {"files": results,
            "note_fa": "برای اعمال کامل، هستهٔ اکسری را یک بار ری‌استارت کنید."}


def geo_due(runtime) -> bool:
    schedule = load_geo_schedule(runtime)
    if not schedule["enabled"]:
        return False
    last = schedule.get("last_run_at")
    if not last:
        return True
    try:
        then = datetime.fromisoformat(last)
    except ValueError:
        return True
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    age_h = (datetime.now(timezone.utc) - then).total_seconds() / 3600
    return age_h >= schedule["interval_hours"]


BBR_KEY = "bbr_desired"


def _sysctl_get(name: str, run: Runner = _run) -> str | None:
    try:
        proc = run(["sysctl", "-n", name], timeout=10)
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:  # noqa: BLE001
        return None


def bbr_status(runtime, run: Runner = _run) -> dict:
    congestion = _sysctl_get("net.ipv4.tcp_congestion_control", run)
    qdisc = _sysctl_get("net.core.default_qdisc", run)
    available = (_sysctl_get("net.ipv4.tcp_available_congestion_control", run)
                 or "").split()
    desired = _kv_load(runtime, BBR_KEY, None)
    return {"congestion_control": congestion, "default_qdisc": qdisc,
            "available": available, "bbr_active": congestion == "bbr",
            "desired": desired}


def set_bbr(runtime, enabled: bool, run: Runner = _run) -> dict:
    """Toggle BBR + fq, remembering the choice.

    Inside the panel container /proc/sys is read-only on stock Docker,
    so the sysctl write can be permission-denied even with NET_ADMIN.
    That is reported honestly: the desired state is saved (watchdog
    re-applies when possible) and the exact host command is returned —
    `sudo zagros-menu bbr on|off` on the server terminal does it with
    host privileges and persists it across reboot.
    """
    def safe(argv):
        try:
            return run(argv, timeout=15)
        except OSError as exc:
            class _P:
                returncode = 1
                stdout = ""
                stderr = str(exc)
            return _P()

    if enabled:
        available = (_sysctl_get(
            "net.ipv4.tcp_available_congestion_control", run) or "").split()
        if available and "bbr" not in available:
            safe(["modprobe", "tcp_bbr"])
            available = (_sysctl_get(
                "net.ipv4.tcp_available_congestion_control", run) or "").split()
        steps = [["sysctl", "-w", "net.core.default_qdisc=fq"],
                 ["sysctl", "-w", "net.ipv4.tcp_congestion_control=bbr"]]
    else:
        steps = [["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"],
                 ["sysctl", "-w", "net.core.default_qdisc=fq_codel"]]
    errors = []
    for argv in steps:
        proc = safe(argv)
        if proc.returncode != 0:
            errors.append((proc.stderr or proc.stdout or "").strip()[:200])
    _kv_save(runtime, BBR_KEY, bool(enabled))
    status = bbr_status(runtime, run)
    status["applied_now"] = not errors and status["bbr_active"] == bool(enabled)
    if errors:
        status["host_command"] = (
            f"sudo zagros-menu bbr {'on' if enabled else 'off'}")
        status["message_fa"] = (
            "انتخاب شما ذخیره شد، ولی کانتینر پنل اجازهٔ تغییر sysctl "
            "سرور را ندارد. روی ترمینال سرور این دستور را بزنید تا "
            f"همان لحظه و برای همیشه اعمال شود: {status['host_command']}")
        status["errors"] = errors
    return status


def reapply_bbr(runtime, run: Runner = _run) -> None:
    desired = _kv_load(runtime, BBR_KEY, None)
    if desired is None:
        return
    current = _sysctl_get("net.ipv4.tcp_congestion_control", run)
    if bool(desired) != (current == "bbr"):
        try:
            set_bbr(runtime, bool(desired), run)
        except Exception as exc:  # noqa: BLE001
            logger.warning("BBR re-apply failed: %s", exc)


def speedtest(*, download_bytes: int = 25_000_000,
              upload_bytes: int = 10_000_000, fetcher=None) -> dict:
    """Real download/upload measurement against Cloudflare's speed edge.

    Honest method label: this measures panel↔Cloudflare, which is the
    server's own uplink quality — exactly what the operator tunes.
    """
    import urllib.request

    def _get(url: str, data: bytes | None = None) -> int:
        if fetcher is not None:
            return fetcher(url, data)
        req = urllib.request.Request(
            url, data=data, headers={"User-Agent": "zagros-panel"},
            method="POST" if data is not None else "GET")
        total = 0
        with urllib.request.urlopen(req, timeout=60) as resp:
            while True:
                chunk = resp.read(262_144)
                if not chunk:
                    break
                total += len(chunk)
        return total

    ping_ms = tcp_ping("speed.cloudflare.com", 443, tries=3)["avg_ms"]
    started = time.monotonic()
    got = _get(f"https://speed.cloudflare.com/__down?bytes={download_bytes}")
    down_s = max(time.monotonic() - started, 0.001)
    started = time.monotonic()
    _get("https://speed.cloudflare.com/__up", b"\0" * upload_bytes)
    up_s = max(time.monotonic() - started, 0.001)
    return {
        "method": "cloudflare-speed-edge",
        "ping_ms": ping_ms,
        "download_mbps": round(got * 8 / down_s / 1e6, 2),
        "upload_mbps": round(upload_bytes * 8 / up_s / 1e6, 2),
        "download_bytes": got, "upload_bytes": upload_bytes,
        "at": datetime.now(timezone.utc).isoformat(),
    }


def tcp_ping(host: str, port: int, *, tries: int = 4,
             timeout: float = 3.0) -> dict:
    samples: list[float] = []
    error = None
    for _ in range(max(1, tries)):
        started = time.monotonic()
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                samples.append((time.monotonic() - started) * 1000)
        except OSError as exc:
            error = str(exc)
        time.sleep(0.05)
    if not samples:
        return {"host": host, "port": int(port), "reachable": False,
                "avg_ms": None, "min_ms": None, "max_ms": None,
                "jitter_ms": None, "loss_percent": 100, "error": error}
    jitter = (sum(abs(b - a) for a, b in zip(samples, samples[1:]))
              / max(len(samples) - 1, 1)) if len(samples) > 1 else 0.0
    return {"host": host, "port": int(port), "reachable": True,
            "avg_ms": round(sum(samples) / len(samples), 2),
            "min_ms": round(min(samples), 2),
            "max_ms": round(max(samples), 2),
            "jitter_ms": round(jitter, 2),
            "loss_percent": round(100 * (tries - len(samples)) / tries),
            "samples_ms": [round(s, 2) for s in samples]}


# --------------------------------------------------------------------- #
# 6. optional PostgreSQL
# --------------------------------------------------------------------- #

def database_status(runtime) -> dict:
    url = ""
    try:
        url = str(runtime.session_factory.kw.get("bind").url)  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001
        try:
            with runtime.session_factory() as session:
                url = str(session.bind.url)  # type: ignore[union-attr]
        except Exception:  # noqa: BLE001
            url = ""
    dialect = url.split(":", 1)[0].split("+", 1)[0] if url else "unknown"
    # never leak credentials: keep only dialect + host/db tail shape
    safe = re.sub(r"://[^@]*@", "://***@", url) if url else ""
    return {"dialect": dialect, "url_masked": safe,
            "is_sqlite": dialect == "sqlite",
            "is_postgresql": dialect.startswith("postgres")}


def migrate_database(source_url: str, target_url: str, *,
                     confirm: bool = False) -> dict:
    """Copy every table SQLite→PostgreSQL (or any SQLAlchemy pair).

    Reflection-based, row-count verified per table, refuses a
    non-empty target unless the operator confirms overwrite. The
    panel is NOT switched automatically: after a verified copy the
    operator sets ZAGROS_DATABASE_URL (CLI menu / .env) and restarts —
    SQLite stays intact as the rollback.
    """
    from sqlalchemy import MetaData, create_engine, inspect, select

    if not confirm:
        raise ValueError("برای شروع مهاجرت، تأیید لازم است")
    if source_url == target_url:
        raise ValueError("مبدأ و مقصد یکی هستند")
    source = create_engine(source_url)
    target = create_engine(target_url)
    try:
        src_meta = MetaData()
        src_meta.reflect(bind=source)
        if not src_meta.tables:
            raise ValueError("در دیتابیس مبدأ جدولی پیدا نشد")
        existing = set(inspect(target).get_table_names())
        overlap = existing & set(src_meta.tables)
        with target.connect() as conn:
            nonempty = []
            for name in sorted(overlap):
                from sqlalchemy import text
                row = conn.execute(
                    text(f'SELECT COUNT(*) FROM "{name}"')).scalar()
                if row:
                    nonempty.append(name)
            if nonempty:
                raise ValueError(
                    "دیتابیس مقصد خالی نیست (جدول‌های دارای داده: "
                    + "، ".join(nonempty[:8]) + ") — اول خالی‌اش کنید")
        # SQLite reflection keeps sqlite type names (DATETIME, BLOB…)
        # that PostgreSQL rejects — rebuild the schema with translated
        # types and convert values (0/1 booleans, datetime strings).
        from sqlalchemy import (Boolean, Column, DateTime, LargeBinary,
                                Table, Text)
        from sqlalchemy.dialects import postgresql as _pg

        def _translate(col):
            t = col.type
            name = type(t).__name__.upper()
            if name in ("DATETIME", "TIMESTAMP"):
                return DateTime(timezone=True)
            if name in ("BLOB", "LARGEBINARY"):
                return LargeBinary()
            if name == "BOOLEAN":
                return Boolean()
            if name in ("VARCHAR", "STRING", "CHAR"):
                # SQLite ignores VARCHAR(n); live data may exceed it and
                # PostgreSQL would truncate-fail. TEXT keeps every byte.
                return Text()
            if name == "JSON":
                return _pg.JSONB() if target.dialect.name == "postgresql" else Text()
            return t.copy() if hasattr(t, "copy") else t

        def _convert(col, value):
            if value is None:
                return None
            name = type(col.type).__name__.upper()
            if name == "BOOLEAN" and isinstance(value, int):
                return bool(value)
            if name in ("DATETIME", "TIMESTAMP") and isinstance(value, str):
                try:
                    parsed = datetime.fromisoformat(
                        value.replace("Z", "+00:00"))
                except ValueError:
                    return None
                return (parsed if parsed.tzinfo
                        else parsed.replace(tzinfo=timezone.utc))
            return value

        dst_meta = MetaData()
        dst_tables = {}
        for table in src_meta.sorted_tables:
            cols = []
            for col in table.columns:
                cols.append(Column(
                    col.name, _translate(col),
                    primary_key=col.primary_key, nullable=col.nullable))
            dst_tables[table.name] = Table(table.name, dst_meta, *cols)
        dst_meta.create_all(bind=target, checkfirst=True)
        report: dict[str, dict] = {}
        for table in src_meta.sorted_tables:
            with source.connect() as sconn:
                rows = [{k: _convert(table.c[k], v)
                         for k, v in r._mapping.items()}
                        for r in sconn.execute(select(table))]
            dst = dst_tables[table.name]
            with target.begin() as tconn:
                if rows:
                    tconn.execute(dst.insert(), rows)
                from sqlalchemy import text
                copied = tconn.execute(
                    text(f'SELECT COUNT(*) FROM "{table.name}"')).scalar()
            report[table.name] = {"source_rows": len(rows),
                                  "target_rows": int(copied or 0),
                                  "ok": len(rows) == int(copied or 0)}
        failed = [n for n, r in report.items() if not r["ok"]]
        return {"tables": report, "table_count": len(report),
                "total_rows": sum(r["source_rows"] for r in report.values()),
                "verified": not failed, "failed_tables": failed,
                "next_fa": "کپی و راستی‌آزمایی تمام شد. برای سوییچ: "
                           "ZAGROS_DATABASE_URL را در .env سرور بگذارید و "
                           "پنل را ری‌استارت کنید (منوی CLI). فایل SQLite "
                           "دست‌نخورده می‌ماند و راه برگشت است."}
    finally:
        source.dispose()
        target.dispose()


# --------------------------------------------------------------------- #
# 7. gaming tunnel studio
# --------------------------------------------------------------------- #

GAMING_KEY = "gaming_studio"
GAMING_CORES = ("veilway", "amneziawg", "wireguard", "openvpn",
                "hysteria2", "hysteria", "tuic")


class GamingServer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64)
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    protocol: str = Field(default="amneziawg", max_length=32)
    note: str | None = Field(default=None, max_length=200)

    @field_validator("host")
    @classmethod
    def _host(cls, v):
        v = str(v).strip()
        if "://" in v or "/" in v or " " in v:
            raise ValueError("فقط آی‌پی یا دامنهٔ سرور را وارد کنید")
        return v


def load_gaming(runtime) -> dict:
    raw = _kv_load(runtime, GAMING_KEY, {}) or {}
    servers = []
    for row in raw.get("servers") or []:
        try:
            servers.append(GamingServer.model_validate(row).model_dump())
        except Exception:  # noqa: BLE001
            continue
    return {"servers": servers,
            "mtu": max(576, min(1500, int(raw.get("mtu") or 1320))),
            "dns": str(raw.get("dns") or "1.1.1.1"),
            "padding": bool(raw.get("padding", True)),
            "last_tests": list(raw.get("last_tests") or [])[-20:]}


def save_gaming(runtime, patch: dict) -> dict:
    current = load_gaming(runtime)
    if patch.get("servers") is not None:
        current["servers"] = [
            GamingServer.model_validate(s).model_dump()
            for s in patch["servers"]][:50]
    for key in ("mtu", "dns", "padding"):
        if patch.get(key) is not None:
            current[key] = patch[key]
    _kv_save(runtime, GAMING_KEY, current)
    return load_gaming(runtime)


async def gaming_overview(runtime) -> dict:
    data = load_gaming(runtime)
    cores = []
    for core_id in GAMING_CORES:
        try:
            if core_id not in runtime.core_manager.list_cores():
                continue
            status = await runtime.core_manager.status(core_id)
            cores.append({
                "core": core_id,
                "enabled": runtime.core_manager.is_enabled(core_id),
                "state": str(getattr(status.state, "value", status.state)),
                "health": str(getattr(status.health, "value", status.health)),
            })
        except Exception as exc:  # noqa: BLE001
            cores.append({"core": core_id, "error": str(exc)[:200]})
    return {**data, "cores": cores,
            "advice_fa": "برای گیمینگ: MTU حدود ۱۳۲۰، DNS ‏1.1.1.1 و "
                         "پروتکل AmneziaWG یا Veilway معمولاً بهترین "
                         "ثبت ضربه را می‌دهند؛ ملاک، حس داخل بازی است "
                         "نه فقط عدد پینگ."}


def gaming_test(runtime, servers: list[dict] | None = None) -> dict:
    data = load_gaming(runtime)
    targets = servers if servers is not None else data["servers"]
    results = []
    for row in targets[:50]:
        server = GamingServer.model_validate(row)
        ping = tcp_ping(server.host, server.port, tries=4)
        results.append({"name": server.name, "host": server.host,
                        "port": server.port, "protocol": server.protocol,
                        **ping,
                        "verdict_fa": _ping_verdict(ping)})
    results.sort(key=lambda r: (r["avg_ms"] is None, r["avg_ms"] or 1e9))
    data["last_tests"] = (data["last_tests"] + [{
        "at": datetime.now(timezone.utc).isoformat(),
        "results": results}])[-20:]
    _kv_save(runtime, GAMING_KEY, data)
    return {"results": results,
            "best": results[0]["name"] if results and results[0]["reachable"] else None}


def _ping_verdict(ping: dict) -> str:
    if not ping.get("reachable"):
        return "در دسترس نیست"
    avg, jitter = ping["avg_ms"], ping["jitter_ms"] or 0
    if avg <= 90 and jitter <= 5:
        return "عالی برای گیمینگ"
    if avg <= 140 and jitter <= 12:
        return "خوب"
    if avg <= 220:
        return "قابل قبول"
    return "ضعیف برای گیمینگ"


# --------------------------------------------------------------------- #
# 9. anti-spoofing egress control (DEFAULT OFF, defensive only)
# --------------------------------------------------------------------- #

ANTISPOOF_KEY = "antispoof_egress"
_NFT_TABLE = "zagros_antispoof"
_PRIVATE_V4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
               "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16")


def load_antispoof(runtime) -> dict:
    raw = _kv_load(runtime, ANTISPOOF_KEY, {}) or {}
    return {"enabled": bool(raw.get("enabled", False)),  # DEFAULT OFF
            "allow_extra": [str(x) for x in (raw.get("allow_extra") or [])],
            "last_applied_at": raw.get("last_applied_at"),
            "last_error": raw.get("last_error")}


def local_addresses() -> dict[str, list[str]]:
    v4, v6 = [], []
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                raw = str(addr.address).split("%")[0]
                try:
                    ip = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                (v4 if ip.version == 4 else v6).append(str(ip))
    except Exception:  # noqa: BLE001
        pass
    if not v4:
        try:
            v4.append(socket.gethostbyname(socket.gethostname()))
        except OSError:
            pass
    return {"ipv4": sorted(set(v4)), "ipv6": sorted(set(v6))}


def antispoof_ruleset(local: dict[str, list[str]],
                      allow_extra: list[str] | None = None) -> str:
    """nftables ruleset: drop outbound packets with a forged source.

    output chain (locally generated): source must be one of our own
    addresses. forward chain (VPN clients etc.): private/tunnel
    sources are legitimate (they get NATed), but a forwarded packet
    claiming a PUBLIC source that is not ours is forged — drop it.
    """
    v4 = list(local.get("ipv4") or [])
    v6 = list(local.get("ipv6") or [])
    for extra in allow_extra or []:
        net = ipaddress.ip_network(str(extra), strict=False)
        (v4 if net.version == 4 else v6).append(str(net))
    v4_set = ", ".join(v4) if v4 else "127.0.0.1"
    v6_set = ", ".join(v6) if v6 else "::1"
    private = ", ".join(_PRIVATE_V4)
    return f"""table inet {_NFT_TABLE} {{
    set local_v4 {{ type ipv4_addr; flags interval; elements = {{ {v4_set} }} }}
    set local_v6 {{ type ipv6_addr; flags interval; elements = {{ {v6_set} }} }}
    chain output {{
        type filter hook output priority -10; policy accept;
        meta nfproto ipv4 ip saddr != @local_v4 counter drop
        meta nfproto ipv6 ip6 saddr != @local_v6 counter drop
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        meta nfproto ipv4 ip saddr != @local_v4 ip saddr != {{ {private} }} counter drop
    }}
}}
"""


def antispoof_status(runtime, run: Runner = _run) -> dict:
    settings = load_antispoof(runtime)
    applied = False
    counters: list[str] = []
    nft = shutil.which("nft")
    if nft:
        try:
            proc = run([nft, "list", "table", "inet", _NFT_TABLE], timeout=10)
            applied = proc.returncode == 0
            if applied:
                counters = [ln.strip() for ln in proc.stdout.splitlines()
                            if "counter" in ln and "drop" in ln]
        except Exception:  # noqa: BLE001
            applied = False
    return {**settings, "applied": applied, "nft_available": bool(nft),
            "local_addresses": local_addresses(), "drop_counters": counters,
            "default_off": True}


def set_antispoof(runtime, enabled: bool,
                  allow_extra: list[str] | None = None,
                  run: Runner = _run) -> dict:
    settings = load_antispoof(runtime)
    if allow_extra is not None:
        # validate every extra network before touching the firewall
        settings["allow_extra"] = [
            str(ipaddress.ip_network(str(x), strict=False))
            for x in allow_extra][:50]
    nft = shutil.which("nft")
    if not nft:
        raise RuntimeError("nftables (nft) روی این سرور نیست")
    if enabled:
        ruleset = antispoof_ruleset(local_addresses(),
                                    settings["allow_extra"])
        # replace atomically: delete old table (ignore absence), load new
        run([nft, "delete", "table", "inet", _NFT_TABLE], timeout=10)
        proc = run([nft, "-f", "-"], timeout=15, input_text=ruleset)
        if proc.returncode != 0:
            settings["last_error"] = (proc.stderr or proc.stdout or "")[:500]
            _kv_save(runtime, ANTISPOOF_KEY, settings)
            raise RuntimeError(
                f"اعمال قانون ضداسپوف ناموفق بود: {settings['last_error']}")
        settings["last_error"] = None
    else:
        proc = run([nft, "delete", "table", "inet", _NFT_TABLE], timeout=10)
        if proc.returncode != 0 and "No such file" not in (proc.stderr or ""):
            # table absent is fine; anything else is reported, not hidden
            settings["last_error"] = (proc.stderr or "")[:500]
    settings["enabled"] = bool(enabled)
    settings["last_applied_at"] = datetime.now(timezone.utc).isoformat()
    _kv_save(runtime, ANTISPOOF_KEY, settings)
    return antispoof_status(runtime, run)


def reapply_antispoof(runtime, run: Runner = _run) -> None:
    """Boot/watchdog re-apply — only when the operator turned it ON."""
    settings = load_antispoof(runtime)
    if not settings["enabled"]:
        return
    if antispoof_status(runtime, run)["applied"]:
        return
    try:
        set_antispoof(runtime, True, run=run)
    except Exception as exc:  # noqa: BLE001
        logger.warning("anti-spoof re-apply failed: %s", exc)
