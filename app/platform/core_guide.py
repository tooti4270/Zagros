"""Operator guidance for every core — what it is for, who needs it.

Fresh-install ruling (operator decision, 11 Dec): a fresh panel ships with ONLY Xray
installed. Every other core is installed on demand from the Cores tab
(catalog), so the catalog must explain — in plain Persian first — what
each core does and who actually needs it, before the operator installs
anything. This module is the single source for that text; the registry
and installed-core API views carry it to the dashboard.

Keep entries honest: caveats that are true in the drivers (alpha
upstream, panel-host-only, legacy/insecure) are stated, not hidden.
A test pins that every registered driver has a guide entry, so a new
core cannot reach the catalog without guidance.
"""
from __future__ import annotations

# core_id -> {fa: {purpose, audience}, en: {purpose, audience}}
CORE_GUIDE: dict[str, dict[str, dict[str, str]]] = {
    "xray": {
        "fa": {
            "purpose": "موتور اصلی و داخلی پنل؛ پروتکل‌های VLESS و VMess و Trojan و Shadowsocks (و MASQUE/Naïve) را می‌دهد و از همان نصب اول آماده است.",
            "audience": "برای همه — اگر تازه شروع کرده‌ای همین کافی است و لازم نیست هیچ هستهٔ دیگری نصب کنی.",
        },
        "en": {
            "purpose": "The panel's built-in engine: VLESS, VMess, Trojan and Shadowsocks (plus MASQUE/Naïve), ready from the first install.",
            "audience": "Everyone — if you are just starting, this alone is enough; you do not need any other core.",
        },
    },
    "sing-box": {
        "fa": {
            "purpose": "پلتفرم پروکسی همه‌کاره: Hysteria2 و TUIC و AnyTLS و ShadowTLS و Snell و SOCKS/HTTP و چند پروتکل دیگر در یک هسته، با مسیریابی قوی.",
            "audience": "وقتی پروتکل‌هایی مثل Hysteria2/TUIC/AnyTLS یا زنجیره‌سازی (chain) می‌خواهی و نمی‌خواهی برای هر کدام هسته جدا نصب کنی.",
        },
        "en": {
            "purpose": "All-in-one proxy platform: Hysteria2, TUIC, AnyTLS, ShadowTLS, Snell, SOCKS/HTTP and more in one core, with rich routing.",
            "audience": "When you want protocols like Hysteria2/TUIC/AnyTLS or chaining without installing a separate core for each.",
        },
    },
    "wireguard": {
        "fa": {
            "purpose": "WireGuard و AmneziaWG (نسخهٔ ضدشناسایی وایرگارد) در یک خانواده؛ تونل سریع و سبک، مناسب گیمینگ و اتصال پایدار.",
            "audience": "برای مشتری گیمینگ یا کسی که تونل واقعی (کل ترافیک دستگاه) می‌خواهد؛ در ایران معمولاً AmneziaWG لازم است، نه وایرگارد ساده.",
        },
        "en": {
            "purpose": "WireGuard plus AmneziaWG (obfuscated WireGuard) in one family; a fast, light tunnel, good for gaming and stable links.",
            "audience": "Gaming customers or anyone who wants a real full-device tunnel; in Iran AmneziaWG is usually needed, not plain WireGuard.",
        },
    },
    "veilway": {
        "fa": {
            "purpose": "تونل وایرگارد داخل پوشش اختصاصی Veilway؛ حالت udp-obfs برای گیمینگ و حالت‌های ws/tls/fronted برای عبور از فیلتر. بالادست هنوز آلفاست و ممیزی امنیتی خارجی ندارد؛ فقط روی سرور پنل کار می‌کند.",
            "audience": "برای تست گیمینگ و مسیرهایی که وایرگارد/AmneziaWG جواب نمی‌دهند — با احتیاط، چون هنوز آلفاست.",
        },
        "en": {
            "purpose": "WireGuard tunnel wrapped in Veilway's own envelope; udp-obfs for gaming, ws/tls/fronted transports for filtered paths. Upstream is alpha with no external security audit; panel-host only.",
            "audience": "Gaming tests and paths where WireGuard/AmneziaWG fail — with care, because it is still alpha.",
        },
    },
    "hysteria2-apernet": {
        "fa": {
            "purpose": "Hysteria2 مستقل (دمون رسمی apernet): روی شبکه‌های پراتلاف و وای‌فای ضعیف با جبران اتلاف، پینگ و پایداری بهتری می‌دهد؛ تعلیق هر کاربر همان لحظه اتصالش را قطع می‌کند. فقط روی سرور پنل.",
            "audience": "مشتری‌هایی که اینترنتشان پراتلاف است (وای‌فای ضعیف، مسیر شلوغ) و با Xray کندی/قطعی دارند.",
        },
        "en": {
            "purpose": "Standalone Hysteria2 (official apernet daemon): loss compensation keeps ping and stability on lossy networks and weak Wi-Fi; suspending a user kicks their live session instantly. Panel-host only.",
            "audience": "Customers on lossy connections (weak Wi-Fi, congested paths) who get lag or drops with Xray.",
        },
    },
    "openvpn": {
        "fa": {
            "purpose": "OpenVPN کلاسیک با حساب کاربری نام/رمز؛ روی تقریباً همهٔ دستگاه‌ها و روترها کلاینت آماده دارد.",
            "audience": "مشتری‌هایی که دستگاه/روترشان فقط OpenVPN می‌شناسد یا فایل .ovpn می‌خواهند.",
        },
        "en": {
            "purpose": "Classic OpenVPN with username/password accounts; ready-made clients exist for almost every device and router.",
            "audience": "Customers whose device/router only speaks OpenVPN, or who ask for an .ovpn file.",
        },
    },
    "webproxy": {
        "fa": {
            "purpose": "پروکسی HTTP و SOCKS5؛ هر کاربر پورت و نام/رمز خودش را می‌گیرد و مصرفش دقیق شمرده و سقف‌گذاری می‌شود.",
            "audience": "برای برنامه‌هایی که فقط پروکسی می‌گیرند (مرورگر، تلگرام دسکتاپ، ابزارهای کاری) و VPN کامل لازم ندارند.",
        },
        "en": {
            "purpose": "HTTP and SOCKS5 proxy; every user gets their own port and credentials, with exact accounting and hard caps.",
            "audience": "Apps that only accept a proxy (browser, Telegram desktop, work tools) and do not need a full VPN.",
        },
    },
    "mtproto": {
        "fa": {
            "purpose": "پروکسی MTProto مخصوص تلگرام؛ فقط تلگرام را عبور می‌دهد، با سکرت جدا برای هر کاربر.",
            "audience": "فقط برای مشتری‌ای که تلگرام می‌خواهد و VPN کامل لازم ندارد.",
        },
        "en": {
            "purpose": "Telegram-only MTProto proxy, with a separate secret per user.",
            "audience": "Customers who only need Telegram and do not want a full VPN.",
        },
    },
    "telegram-web": {
        "fa": {
            "purpose": "پروکسی WEB تلگرام (موتور telemt): ترافیک MTProto داخل HTTPS روی دامنهٔ خودت و پورت ۴۴۳؛ مشتری لینک tg://webproxy می‌گیرد و در تلگرام (دسکتاپ و موبایل‌های جدید) به‌عنوان پروکسی WEB اضافه می‌کند. سکرت و تگ تبلیغ جدا برای هر کاربر، مصرف دقیق شمرده می‌شود و تعلیق، اتصال زنده را همان لحظه قطع می‌کند. پیش‌نیاز: دامنه‌ای که رکورد A آن به همین سرور اشاره کند، گواهی معتبر همان دامنه در پنل (دامنه و SSL یک‌کلیکی) و آزاد بودن پورت ۴۴۳. فقط روی سرور پنل کار می‌کند، نه روی نود.",
            "audience": "مشتری‌ای که فقط تلگرام می‌خواهد و پروکسی MTProto معمولی برایش بسته/کند است؛ چون روی HTTPS و پورت ۴۴۳ با دامنهٔ واقعی کار می‌کند، از خیلی از فیلترها رد می‌شود.",
        },
        "en": {
            "purpose": "Telegram WEB proxy (telemt engine): MTProxy traffic inside HTTPS on your own domain, port 443; customers get a tg://webproxy link and add it as a WEB proxy in Telegram (Desktop and newer mobile builds). Per-user secret and ad tag, exact accounting, suspend cuts live sessions instantly. Requires: a domain whose A record points to this server, a valid certificate for it in the panel (one-click Domain & SSL), and port 443 free. Panel-host only, not on nodes.",
            "audience": "Customers who only need Telegram where the plain MTProto proxy is blocked or slow; running over HTTPS:443 with a real domain passes many filters.",
        },
    },
    "openconnect": {
        "fa": {
            "purpose": "VPN از نوع AnyConnect (OpenConnect/ocserv) روی TLS/DTLS با نام/رمز؛ کلاینت رسمی سیسکو و OpenConnect به آن وصل می‌شوند.",
            "audience": "محیط‌های کاری/دانشگاهی یا دستگاه‌هایی که AnyConnect می‌خواهند.",
        },
        "en": {
            "purpose": "AnyConnect-style VPN (OpenConnect/ocserv) over TLS/DTLS with username/password; Cisco and OpenConnect clients connect to it.",
            "audience": "Work/university environments or devices that require AnyConnect.",
        },
    },
    "strongswan": {
        "fa": {
            "purpose": "خانوادهٔ IPsec: ‏IKEv2 برای کاربر (با نام/رمز، بدون اپ اضافه روی موبایل و ویندوز) و GRE برای اتصال سایت‌به‌سایت.",
            "audience": "مشتری‌ای که VPN داخلی خود گوشی/ویندوز را می‌خواهد و نمی‌خواهد اپ نصب کند؛ یا اتصال دو شبکه با GRE.",
        },
        "en": {
            "purpose": "IPsec family: IKEv2 for users (username/password, built into phones and Windows, no extra app) and GRE for site-to-site links.",
            "audience": "Customers who want the phone/Windows built-in VPN without installing an app; or joining two networks over GRE.",
        },
    },
    "ssh": {
        "fa": {
            "purpose": "تونل SSH با حساب واقعی لینوکس؛ فوروارد پورت و SOCKS روی اتصال SSH.",
            "audience": "کاربر فنی که تونل SSH می‌خواهد؛ برای مشتری عادی مناسب نیست.",
        },
        "en": {
            "purpose": "SSH tunnelling with real Linux accounts; port forwarding and SOCKS over an SSH connection.",
            "audience": "Technical users who ask for an SSH tunnel; not for ordinary customers.",
        },
    },
    "mieru": {
        "fa": {
            "purpose": "پروکسی Mieru با لینک اشتراک mierus:// برای کلاینت رسمی خودش؛ ترافیک هر کاربر شمرده می‌شود.",
            "audience": "وقتی مسیرهای معمول بسته‌اند و می‌خواهی یک پروتکل متفاوت را امتحان کنی.",
        },
        "en": {
            "purpose": "Mieru proxy with mierus:// subscription links for its official client; per-user traffic accounting.",
            "audience": "When the usual paths are blocked and you want to try a different protocol.",
        },
    },
    "trusttunnel": {
        "fa": {
            "purpose": "TrustTunnel ‏(AdGuard) با نام/رمز هر کاربر و لینک tt:// برای اپ رسمی؛ روی TLS کار می‌کند.",
            "audience": "مشتری‌ای که اپ TrustTunnel دارد یا مسیر TLS برایش بهتر جواب می‌دهد.",
        },
        "en": {
            "purpose": "TrustTunnel (AdGuard) with per-user credentials and tt:// links for the official app; runs over TLS.",
            "audience": "Customers who use the TrustTunnel app or whose path works better over TLS.",
        },
    },
    "softether": {
        "fa": {
            "purpose": "SoftEther با چند پروتکل قدیمی و جدید در یک جا: L2TP/IPsec و SSTP و OpenVPN سازگار و پروتکل خود SoftEther.",
            "audience": "دستگاه‌های قدیمی یا مشتری‌ای که L2TP/SSTP می‌خواهد و اپ مدرن نمی‌تواند نصب کند.",
        },
        "en": {
            "purpose": "SoftEther with several protocols in one place: L2TP/IPsec, SSTP, OpenVPN compatibility and SoftEther's own protocol.",
            "audience": "Legacy devices, or customers who need L2TP/SSTP and cannot install a modern app.",
        },
    },
    "pptp": {
        "fa": {
            "purpose": "PPTP قدیمی و ناامن (MS-CHAPv2/MPPE128 ضعف رمزنگاری شناخته‌شده دارد)؛ فقط برای دستگاه‌هایی که هیچ گزینهٔ مدرنی ندارند. بعد از نصب، غیرفعال می‌ماند تا خودت فعالش کنی.",
            "audience": "فقط و فقط دستگاه خیلی قدیمی بدون هیچ VPN مدرن — برای بقیه هرگز.",
        },
        "en": {
            "purpose": "Legacy, insecure PPTP (MS-CHAPv2/MPPE128 have known cryptographic weaknesses); only for devices with no modern option. It stays disabled after install until you enable it.",
            "audience": "Only a very old device with no modern VPN at all — never for anyone else.",
        },
    },
}


def guide_for(core_id: str) -> dict[str, dict[str, str]] | None:
    """Guidance for one core, or None when the core has no entry yet."""
    guide = CORE_GUIDE.get(core_id)
    if guide is None:
        return None
    return {lang: dict(text) for lang, text in guide.items()}
