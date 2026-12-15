"""One-click domain + SSL for the panel (Settings → General).

The operator types a domain; the panel then, in order:

1. verifies DNS really points at THIS server (A/AAAA vs the server's
   public IPs) — issuing against a wrong DNS record only burns Let's
   Encrypt rate limits and fails confusingly, so it is refused upfront
   with plain-Persian guidance naming the exact record to create;
2. checks port 80 is free for the HTTP-01 challenge and that the chosen
   HTTPS port is not owned by a core (e.g. OpenConnect on 443);
3. issues a real Let's Encrypt certificate through the existing ACME
   engine (:mod:`app.platform.acme`, certbot standalone HTTP-01);
4. hands the validated HTTPS binding to the host agent (atomic recreate
   + health-check + rollback — the panel container never restarts
   itself) and points the subscription/portal URLs at the same origin;
5. auto-renews via the existing 12 h ACME sweep, which now also asks
   the host agent to reload the panel when the panel certificate was
   the one renewed.

Revert restores the exact previous HTTP binding + portal settings
through the same host-agent transaction. A staging issuance proves the
whole ACME path against Let's Encrypt's test CA but is NEVER applied —
browsers do not trust staging certificates.

Every operator-facing verdict is plain Persian (``message_fa`` /
``guidance_fa``) with a stable machine ``code``; the raw client tail is
kept separately for support, never as the headline.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket

logger = logging.getLogger(__name__)


class DomainSSLError(RuntimeError):
    """A one-click step failed — message is already plain Persian."""

    def __init__(self, message_fa: str, *, code: str = "domain_ssl_error",
                 detail: str = ""):
        super().__init__(message_fa)
        self.message_fa = message_fa
        self.code = code
        self.detail = detail


def validate_panel_domain(domain: str) -> str:
    """Normalize a panel domain for one-click SSL (HTTP-01, no wildcard)."""
    from app.platform import acme

    raw = (domain or "").strip()
    if "://" in raw or "/" in raw or " " in raw:
        raise DomainSSLError(
            "فقط خودِ دامنه را وارد کنید، بدون https:// و بدون مسیر؛ "
            "مثلاً panel.example.com",
            code="domain_invalid")
    if raw.startswith("*."):
        raise DomainSSLError(
            "دامنهٔ ستاره‌دار (*.) برای پنل با این روش نمی‌شود؛ یک زیردامنهٔ "
            "مشخص وارد کنید، مثلاً panel.example.com. گواهی ستاره‌دار از "
            "صفحهٔ «گواهی‌ها» با روش DNS-01 صادر می‌شود.",
            code="domain_wildcard")
    try:
        return acme.validate_domain(raw)
    except acme.ACMEError as exc:
        raise DomainSSLError(
            "این دامنه معتبر نیست. یک دامنهٔ کامل وارد کنید، "
            "مثلاً panel.example.com (آی‌پی قبول نیست).",
            code="domain_invalid", detail=str(exc)) from exc


# --------------------------------------------------------------------- #
# server identity + DNS verification
# --------------------------------------------------------------------- #

def server_public_ips() -> list[str]:
    """Public IPs this server is reachable on (best effort, honest empty).

    ``ZAGROS_PUBLIC_IP`` / ``ZAGROS_PUBLIC_IPS`` (comma list) wins — NAT
    setups where egress != ingress must say so. Otherwise the existing
    public-IP probe plus any globally-routable interface address.
    """
    configured = (os.environ.get("ZAGROS_PUBLIC_IPS")
                  or os.environ.get("ZAGROS_PUBLIC_IP") or "")
    ips: list[str] = []
    for part in configured.replace(";", ",").split(","):
        part = part.strip().strip("[]")
        if not part:
            continue
        try:
            ips.append(str(ipaddress.ip_address(part)))
        except ValueError:
            continue
    if ips:
        return ips
    try:
        from app.utils.system import get_public_ip

        found = get_public_ip()
        if found:
            ips.append(str(ipaddress.ip_address(str(found).strip("[]"))))
    except Exception:  # noqa: BLE001 — detection must never crash the flow
        pass
    try:
        import psutil

        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                try:
                    ip = ipaddress.ip_address(str(addr.address).split("%")[0])
                except ValueError:
                    continue
                if ip.is_global and str(ip) not in ips:
                    ips.append(str(ip))
    except Exception:  # noqa: BLE001
        pass
    return ips


def _resolve(domain: str) -> tuple[list[str], list[str]]:
    """(A records, AAAA records) via the system resolver."""
    a: list[str] = []
    aaaa: list[str] = []
    try:
        infos = socket.getaddrinfo(domain, 80, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return a, aaaa
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = str(sockaddr[0])
        target = a if family == socket.AF_INET else aaaa
        if ip not in target:
            target.append(ip)
    return a, aaaa


def check_dns(domain: str, *, server_ips: list[str] | None = None,
              resolver=None) -> dict:
    """Does ``domain`` point at this server? Verdict + Persian guidance."""
    domain = validate_panel_domain(domain)
    ips = list(server_ips) if server_ips is not None else server_public_ips()
    resolve = resolver or _resolve
    try:
        resolved_a, resolved_aaaa = resolve(domain)
    except Exception as exc:  # noqa: BLE001 — resolver failure is a verdict
        resolved_a, resolved_aaaa = [], []
        logger.warning("domain-ssl DNS resolve failed for %s: %s", domain, exc)
    resolved_a = [str(ipaddress.ip_address(i)) for i in resolved_a]
    resolved_aaaa = [str(ipaddress.ip_address(i)) for i in resolved_aaaa]
    server_v4 = [i for i in ips if ":" not in i]
    server_v6 = [i for i in ips if ":" in i]
    base = {"domain": domain, "resolved_a": resolved_a,
            "resolved_aaaa": resolved_aaaa, "server_ips": ips}
    a_value = server_v4[0] if server_v4 else (ips[0] if ips else "آی‌پی سرور")
    guidance = (
        f"در پنل DNS دامنه‌تان یک رکورد A بسازید: نام = «{domain}» "
        f"(یا فقط بخش اولش) و مقدار = {a_value}؛ اگر رکورد AAAA دارید که به "
        "این سرور اشاره نمی‌کند حذفش کنید. بعد از ذخیره، چند دقیقه صبر "
        "کنید تا DNS پخش شود و دوباره «بررسی DNS» را بزنید. "
        "همچنین پورت 80 و پورت HTTPS انتخابی باید در فایروال سرور "
        "(مثلاً Lightsail) باز باشند.")
    if not ips:
        return {**base, "ok": False, "code": "server_ip_unknown",
                "message_fa": "آی‌پی عمومی این سرور مشخص نشد، پس نمی‌توانیم "
                              "مطمئن شویم دامنه به همین سرور اشاره می‌کند. "
                              "اتصال اینترنت سرور را بررسی کنید یا "
                              "ZAGROS_PUBLIC_IP را در .env تنظیم کنید.",
                "guidance_fa": guidance}
    if not resolved_a and not resolved_aaaa:
        return {**base, "ok": False, "code": "dns_no_records",
                "message_fa": f"برای «{domain}» هیچ رکورد DNS پیدا نشد؛ "
                              "یعنی هنوز به هیچ سروری اشاره نمی‌کند.",
                "guidance_fa": guidance}
    a_ok = bool(set(resolved_a) & set(server_v4))
    aaaa_ok = bool(set(resolved_aaaa) & set(server_v6))
    if resolved_aaaa and not aaaa_ok and a_ok:
        # LE prefers IPv6 when AAAA exists; a stray AAAA breaks HTTP-01
        # even with a perfect A record.
        return {**base, "ok": False, "code": "dns_aaaa_mismatch",
                "message_fa": f"رکورد A درست است، ولی رکورد AAAA دامنه به "
                              f"{'، '.join(resolved_aaaa)} اشاره می‌کند که "
                              "این سرور نیست؛ Let's Encrypt ممکن است از "
                              "همان مسیر بررسی کند و صدور گواهی شکست بخورد. "
                              "رکورد AAAA را حذف کنید یا به آی‌پی IPv6 "
                              "همین سرور اشاره‌اش بدهید.",
                "guidance_fa": guidance}
    if a_ok or aaaa_ok:
        return {**base, "ok": True, "code": "dns_ok",
                "message_fa": f"DNS درست است: «{domain}» به همین سرور "
                              f"({', '.join(resolved_a + resolved_aaaa)}) "
                              "اشاره می‌کند.",
                "guidance_fa": ""}
    seen = "، ".join(resolved_a + resolved_aaaa)
    return {**base, "ok": False, "code": "dns_mismatch",
            "message_fa": f"«{domain}» الان به {seen} اشاره می‌کند، نه به "
                          f"این سرور ({'، '.join(ips)}). تا وقتی DNS درست "
                          "نشود گواهی صادر نمی‌شود.",
            "guidance_fa": guidance}


def port80_status() -> dict:
    """HTTP-01 standalone needs to bind :80 briefly."""
    from app.platform import acme

    try:
        acme.port80_probe()
    except acme.ACMEError as exc:
        return {"free": False,
                "message_fa": "پورت 80 سرور الان دست یک سرویس دیگر است و "
                              "برای صدور گواهی (بررسی HTTP-01) باید موقتاً "
                              "آزاد باشد. سرویسی که روی 80 گوش می‌دهد را "
                              "متوقف کنید یا جابه‌جا کنید و دوباره تلاش کنید.",
                "detail": str(exc)}
    return {"free": True,
            "message_fa": "پورت 80 آزاد است (برای صدور گواهی لازم است و "
                          "باید در فایروال سرور هم باز باشد).",
            "detail": ""}


def persian_acme_error(raw: str) -> str:
    """Map an ACME client failure tail to plain Persian + next step."""
    text = (raw or "").lower()
    if "too many" in text or "rate limit" in text or "ratelimit" in text:
        return ("Let's Encrypt برای این دامنه موقتاً محدودیت صدور گذاشته "
                "(صدورهای ناموفق یا زیاد). چند ساعت صبر کنید و دوباره "
                "تلاش کنید؛ تا آن موقع پنل روی HTTP می‌ماند.")
    if ("unauthorized" in text or "invalid response" in text
            or "connection refused" in text or "timeout" in text
            or "timed out" in text or "dns" in text):
        return ("Let's Encrypt نتوانست از بیرون به دامنه و پورت 80 این سرور "
                "برسد. سه چیز را بررسی کنید: ۱) رکورد A دامنه روی آی‌پی "
                "همین سرور باشد؛ ۲) پورت 80 در فایروال سرور (مثلاً "
                "Lightsail) باز باشد؛ ۳) دامنه پشت CDN/پروکسی (مثل "
                "Cloudflare با ابر نارنجی) نباشد یا موقتاً خاموشش کنید.")
    if "port 80" in text:
        return ("پورت 80 آزاد نیست؛ سرویسی که روی آن گوش می‌دهد را متوقف "
                "یا جابه‌جا کنید و دوباره تلاش کنید.")
    if "no acme client" in text:
        return ("ابزار صدور گواهی (certbot) روی این سرور پیدا نشد. از ایمیج "
                "رسمی پنل استفاده کنید یا certbot را نصب کنید.")
    if "already has an acme-managed" in text:
        return ("برای این دامنه از قبل گواهی مدیریت‌شده هست؛ از دکمهٔ "
                "«تمدید» استفاده کنید یا صدور مجدد را انتخاب کنید.")
    return ("صدور گواهی ناموفق بود. متن خطای ابزار صدور در جزئیات آمده؛ "
            "پنل دست نخورده روی HTTP مانده است.")


# KV keys shared with admin_api (single definition, imported there).
PANEL_NETWORK_KEY = "admin.panel.network.v1"
PANEL_NETWORK_APPLIED_KEY = "admin.panel.network.applied.v1"
PANEL_NETWORK_PENDING_KEY = "admin.panel.network.pending.v1"
DOMAIN_SSL_KEY = "admin.domain_ssl.v1"


def maybe_reload_panel_after_renew(session_factory, renewed_domains,
                                   requester=None) -> dict | None:
    """After auto-renewal, reload the panel if ITS certificate renewed.

    The running uvicorn TLS listener keeps the old certificate in memory;
    a renewed file on disk alone changes nothing until restart. When the
    renewed domain is the panel's HTTPS domain, ask the host agent to
    re-apply the identical binding (atomic recreate + health-check +
    rollback). Skipped while another network transaction is pending —
    that transaction's own recreate loads the newest file anyway.
    """
    renewed = {str(d).lower() for d in (renewed_domains or [])}
    if not renewed or session_factory is None:
        return None
    from app.platform import settings_kv
    from app.platform.network_settings import (
        HostNetworkRequest, PanelNetworkSettings)

    if settings_kv.load(session_factory, PANEL_NETWORK_PENDING_KEY):
        return None
    raw = (settings_kv.load(session_factory, PANEL_NETWORK_APPLIED_KEY)
           or settings_kv.load(session_factory, PANEL_NETWORK_KEY))
    if not isinstance(raw, dict):
        return None
    try:
        settings = PanelNetworkSettings.model_validate(raw)
    except Exception:  # noqa: BLE001 — a broken desired state reloads nothing
        return None
    if settings.scheme != "https" or not settings.domain:
        return None
    if settings.domain.lower() not in renewed:
        return None
    agent = requester or HostNetworkRequest()
    if not agent.agent_ready():
        logger.warning("domain-ssl: panel cert %s renewed but host agent "
                       "is not installed — restart the panel to load it",
                       settings.domain)
        return None
    accepted = agent.request(settings)
    logger.info("domain-ssl: panel cert %s renewed; host reload requested "
                "(operation %s)", settings.domain,
                accepted.get("operation_id"))
    return accepted
