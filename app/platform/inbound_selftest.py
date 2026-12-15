"""In-panel inbound self-test — «درست ساختم؟» answered with proof.

After an operator creates/edits an inbound (and on demand from the
Inbounds page) the panel verifies, server-side on the master host:

1. the core process is actually running;
2. something is really LISTENING on the inbound's port(s)
   (``/proc/net/{tcp,tcp6,udp,udp6}`` — the panel container runs with
   host networking, so this is the host's own socket table);
3. an active probe where the protocol allows one without credentials:
   TCP connect, TLS handshake (incl. REALITY, which answers a plain
   TLS ClientHello with the borrowed site's handshake), SSH banner,
   HTTP-proxy / SOCKS5 greeting, PPTP control reply, WebSocket upgrade
   answer, OpenVPN UDP hard-reset reply, QUIC version-negotiation
   reply (unobfuscated Hysteria2/TUIC/MASQUE).

Honesty rules (the depth is reported, never inflated):
* ``handshake`` — a protocol-level answer came back;
* ``connect``   — TCP accepted the connection (protocol stays silent
  without credentials: VLESS/VMess/Trojan-plain/MTProto/Mieru/…);
* ``listener``  — UDP protocol that by design never answers an
  unauthenticated probe (WireGuard/AmneziaWG/Veilway/IKEv2/L2TP, or
  salamander-obfuscated Hysteria2): only the bound socket is proven;
* ``core``      — port-less protocols (GRE/EtherIP): only the running
  core is proven.

An inbound placed only on node(s) is NOT red: the master correctly
does not listen for it, so the verdict is ``node_only`` (neutral).

Every verdict carries a plain-Persian reason a newcomer can act on.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import ssl
import struct
import time
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------- #
# socket plan: which (proto, port) pairs an inbound must listen on
# --------------------------------------------------------------------- #

_UDP_ONLY = {"wireguard", "amneziawg", "hysteria2", "hysteria", "tuic", "masque",
             "l2tp", "l2tp_raw"}
_TCP_ONLY = {"ssh", "pptp", "sstp", "softether", "mtproto", "web", "anytls",
             "shadowtls", "snell", "naive", "http", "socks5", "socks",
             "mixed"}
_TCP_UDP = {"openconnect", "trusttunnel"}
_PORTLESS = {"gre", "etherip", "tun"}
_UDP_TRANSPORTS = {"udp", "kcp", "quic", "hysteria", "udp-obfs", "fronted"}
# protocols whose TCP side is a TLS handshake even without an explicit
# security field in the studio document
_TLS_PROTOCOLS = {"openconnect", "trusttunnel", "sstp", "anytls", "naive", "web"}


def _entry_field(entry: dict, *names: str) -> Any:
    for name in names:
        value = entry.get(name)
        if value not in (None, ""):
            return value
    return None


def plan_sockets(protocol: str, port: int | None,
                 entry: dict | None = None) -> list[dict[str, Any]]:
    """The sockets this inbound must own. ``[]`` for port-less protocols
    (GRE/EtherIP ride an IP protocol number, not a port)."""
    entry = entry or {}
    proto = (protocol or "").strip().lower()
    if proto in _PORTLESS or not port:
        return []
    transport = str(_entry_field(entry, "transport") or "").strip().lower()
    stream = entry.get("streamSettings") or {}
    if not transport and isinstance(stream, dict):
        transport = str(stream.get("network") or "").strip().lower()

    def sock(kind: str, p: int) -> dict[str, Any]:
        return {"proto": kind, "port": int(p)}

    if proto == "ikev2":
        socks = [sock("udp", port)]
        nat = entry.get("nat_port")
        if nat and int(nat) != int(port):
            socks.append(sock("udp", int(nat)))
        return socks
    if proto in _UDP_ONLY:
        return [sock("udp", port)]
    if proto in _TCP_UDP:
        return [sock("tcp", port), sock("udp", port)]
    if proto == "ovpn" or proto == "openvpn":
        return [sock("udp" if transport != "tcp" else "tcp", port)]
    if proto == "mieru":
        return [sock("udp" if transport == "udp" else "tcp", port)]
    if proto in ("udp-obfs", "ws", "tls", "fronted"):  # veilway members
        return [sock("udp" if proto in _UDP_TRANSPORTS else "tcp", port)]
    if proto == "shadowsocks":
        network = str((entry.get("settings") or {}).get("network")
                      or transport or "tcp").lower()
        socks = []
        if "tcp" in network:
            socks.append(sock("tcp", port))
        if "udp" in network:
            socks.append(sock("udp", port))
        return socks or [sock("tcp", port)]
    if proto in _TCP_ONLY:
        return [sock("tcp", port)]
    # xray / sing-box family (vless, vmess, trojan, …): the transport
    # decides; plain/ws/grpc/xhttp ride TCP, kcp/quic ride UDP.
    if transport in _UDP_TRANSPORTS:
        return [sock("udp", port)]
    return [sock("tcp", port)]


def security_of(protocol: str, entry: dict | None) -> str:
    """'tls' | 'reality' | 'none' for the TCP side of this inbound."""
    entry = entry or {}
    security = str(entry.get("security") or "").strip().lower()
    stream = entry.get("streamSettings") or {}
    if not security and isinstance(stream, dict):
        security = str(stream.get("security") or "").strip().lower()
    if security in ("tls", "reality"):
        return security
    if (protocol or "").strip().lower() in _TLS_PROTOCOLS:
        return "tls"
    # trojan without an explicit field is TLS by definition in xray;
    # sing-box studio docs always carry the field, so this only fires
    # for hand-written native documents.
    if (protocol or "").strip().lower() == "trojan" and not security:
        return "tls"
    return "none"


def sni_of(entry: dict | None) -> str | None:
    entry = entry or {}
    for name in ("sni", "server_name", "serverName", "hostname", "host"):
        value = entry.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip().split(",")[0].strip()
    stream = entry.get("streamSettings") or {}
    if isinstance(stream, dict):
        tls = stream.get("tlsSettings") or {}
        if isinstance(tls, dict) and tls.get("serverName"):
            return str(tls["serverName"])
        reality = stream.get("realitySettings") or {}
        if isinstance(reality, dict):
            names = reality.get("serverNames") or []
            if names:
                return str(names[0])
            dest = str(reality.get("dest") or "")
            if ":" in dest:
                return dest.rsplit(":", 1)[0]
    reality = entry.get("reality") or {}
    if isinstance(reality, dict):
        names = reality.get("server_names") or reality.get("serverNames") or []
        if names:
            return str(names[0])
    return None


# --------------------------------------------------------------------- #
# /proc/net listener table
# --------------------------------------------------------------------- #

def _proc_addr_to_ip(hex_addr: str) -> str | None:
    try:
        if len(hex_addr) == 8:  # IPv4, little-endian words
            raw = bytes.fromhex(hex_addr)[::-1]
            return str(ipaddress.IPv4Address(raw))
        if len(hex_addr) == 32:  # IPv6, four little-endian words
            raw = b"".join(bytes.fromhex(hex_addr[i:i + 8])[::-1]
                           for i in range(0, 32, 8))
            return str(ipaddress.IPv6Address(raw))
    except ValueError:
        return None
    return None


def parse_proc_net(text: str, proto: str) -> list[dict[str, Any]]:
    """Listening/bound sockets from one /proc/net/{tcp,udp}[6] dump."""
    out: list[dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        local, _remote, state = parts[1], parts[2], parts[3]
        if ":" not in local:
            continue
        hex_addr, hex_port = local.rsplit(":", 1)
        try:
            port = int(hex_port, 16)
        except ValueError:
            continue
        if proto == "tcp" and state != "0A":  # 0A = LISTEN
            continue
        out.append({"proto": proto, "port": port,
                    "address": _proc_addr_to_ip(hex_addr)})
    return out


def read_listeners(proc_root: str = "/proc/net") -> list[dict[str, Any]]:
    listeners: list[dict[str, Any]] = []
    for name, proto in (("tcp", "tcp"), ("tcp6", "tcp"),
                        ("udp", "udp"), ("udp6", "udp")):
        try:
            with open(os.path.join(proc_root, name),
                      encoding="ascii", errors="replace") as fh:
                listeners.extend(parse_proc_net(fh.read(), proto))
        except OSError:
            continue
    return listeners


_WILDCARDS = {"0.0.0.0", "::", None}


def listener_present(listeners: list[dict], proto: str, port: int,
                     listen: str | None) -> bool:
    want = (listen or "").strip() or None
    for item in listeners:
        if item["proto"] != proto or item["port"] != port:
            continue
        addr = item.get("address")
        if want in _WILDCARDS or addr in _WILDCARDS or addr == want:
            return True
        # a v4-mapped bind answers the plain v4 listen and vice versa
        if addr and want and addr.endswith(want):
            return True
    return False


# --------------------------------------------------------------------- #
# active probes (no credentials, short timeouts, never raise)
# --------------------------------------------------------------------- #

def _connect_host(listen: str | None) -> str:
    host = (listen or "").strip()
    if host in ("", "0.0.0.0", "*"):
        return "127.0.0.1"
    if host == "::":
        return "::1"
    return host


def probe_tcp(host: str, port: int, timeout: float = 3.0) -> dict[str, Any]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"ok": True,
                    "latency_ms": round((time.monotonic() - started) * 1000)}
    except OSError as exc:
        return {"ok": False, "error": type(exc).__name__,
                "detail": str(exc)}


def probe_tls(host: str, port: int, sni: str | None,
              timeout: float = 4.0) -> dict[str, Any]:
    """A real TLS handshake. Certificate verification is OFF on purpose:
    self-signed / borrowed (REALITY) certificates are legitimate here —
    the question is only whether the handshake completes."""
    started = time.monotonic()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            # some servers (TrustTunnel) drop a ClientHello with no SNI;
            # a placeholder name still proves the handshake end-to-end
            with ctx.wrap_socket(raw,
                                 server_hostname=sni or "localhost") as tls:
                return {"ok": True, "tls_version": tls.version(),
                        "latency_ms": round((time.monotonic() - started) * 1000)}
    except (OSError, ssl.SSLError) as exc:
        return {"ok": False, "error": type(exc).__name__,
                "detail": str(exc)}


def _tcp_exchange(host: str, port: int, payload: bytes | None,
                  timeout: float = 3.0, read: int = 512) -> bytes | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if payload:
                sock.sendall(payload)
            return sock.recv(read)
    except OSError:
        return None


def probe_app_tcp(protocol: str, transport: str, host: str,
                  port: int) -> dict[str, Any] | None:
    """Protocol greeting where one exists without credentials.
    Returns None when the protocol has no such greeting (connect-only)."""
    proto = (protocol or "").strip().lower()
    if proto == "ssh":
        data = _tcp_exchange(host, port, None)
        if data and data.startswith(b"SSH-"):
            return {"ok": True, "detail": data.splitlines()[0][:60].decode(
                "ascii", "replace")}
        return {"ok": False, "detail": "no SSH banner"}
    if proto in ("http", "mixed"):
        data = _tcp_exchange(
            host, port,
            b"GET http://127.0.0.1/ HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        if data and data.startswith(b"HTTP/"):
            return {"ok": True,
                    "detail": data.splitlines()[0][:60].decode("ascii", "replace")}
        return {"ok": False, "detail": "no HTTP proxy answer"}
    if proto in ("socks5", "socks"):
        data = _tcp_exchange(host, port, b"\x05\x01\x00")
        if data and len(data) >= 2 and data[0] == 0x05:
            return {"ok": True, "detail": "SOCKS5 greeting answered"}
        return {"ok": False, "detail": "no SOCKS5 greeting"}
    if proto == "pptp":
        # Start-Control-Connection-Request (RFC 2637): length, type=1,
        # magic cookie, message type=1, protocol version, framing/bearer
        # caps, max channels, firmware, hostname[64], vendor[64].
        payload = struct.pack(">HHIHHHIIHH", 156, 1, 0x1A2B3C4D, 1,
                              0x0100, 0, 0x03, 0x03, 0, 0)
        payload += b"zagros-selftest".ljust(64, b"\x00")
        payload += b"zagros".ljust(64, b"\x00")
        payload = payload.ljust(156, b"\x00")  # accel-ppp wants all 156
        data = _tcp_exchange(host, port, payload)
        if data and len(data) >= 12 and data[4:8] == bytes.fromhex("1a2b3c4d"):
            return {"ok": True, "detail": "PPTP control reply"}
        return {"ok": False, "detail": "no PPTP control reply"}
    if transport in ("ws", "websocket", "xhttp", "httpupgrade"):
        # any HTTP answer (101/400/403/404) proves the WS endpoint is
        # the thing answering on this port, not some other service.
        data = _tcp_exchange(
            host, port,
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Key: "
            b"dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        if data and data.startswith(b"HTTP/"):
            return {"ok": True,
                    "detail": data.splitlines()[0][:60].decode("ascii", "replace")}
        return {"ok": False, "detail": "no HTTP/WebSocket answer"}
    return None


def _udp_exchange(host: str, port: int, payload: bytes,
                  timeout: float = 2.5) -> bytes | None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.send(payload)
            return sock.recv(2048)
    except OSError:
        return None


def probe_udp_app(protocol: str, entry: dict, host: str,
                  port: int) -> dict[str, Any] | None:
    """UDP protocol answer where one exists unauthenticated.
    None = by-design silent (listener check is the honest depth)."""
    proto = (protocol or "").strip().lower()
    if proto in ("ovpn", "openvpn"):
        # P_CONTROL_HARD_RESET_CLIENT_V2: opcode 7<<3, session id,
        # ack-array length 0, packet id 0. A live server answers with
        # its own hard-reset (opcode 8) — no credentials involved.
        payload = bytes([7 << 3]) + os.urandom(8) + b"\x00" + struct.pack(">I", 0)
        data = _udp_exchange(host, port, payload)
        if data and (data[0] >> 3) in (8, 9):
            return {"ok": True, "detail": "OpenVPN hard-reset reply"}
        return None  # some builds stay silent pre-auth; listener decides
    if proto in ("hysteria2", "hysteria", "tuic", "masque"):
        if entry.get("has_obfs") or str(entry.get("obfs_mode") or "") not in ("", "none"):
            return None  # salamander scrambles everything pre-auth
        # QUIC long header with a reserved version → a real QUIC server
        # answers Version Negotiation (RFC 9000 §6).
        dcid = os.urandom(8)
        payload = (bytes([0xC0]) + struct.pack(">I", 0x0A0A0A0A)
                   + bytes([len(dcid)]) + dcid + b"\x00")
        payload = payload.ljust(1200, b"\x00")
        data = _udp_exchange(host, port, payload)
        if data and data[0] & 0x80:
            return {"ok": True, "detail": "QUIC version-negotiation reply"}
        return None
    return None


# --------------------------------------------------------------------- #
# verdict assembly
# --------------------------------------------------------------------- #

_DEPTH_FA = {
    "handshake": "اتصال و دست‌دادن خودِ پروتکل هم بررسی شد",
    "connect": "اتصال TCP بررسی شد (این پروتکل بدون نام کاربری جواب نمی‌دهد)",
    "listener": "این پروتکل به پیام آزمایشی جواب نمی‌دهد؛ گوش‌دادن روی پورت بررسی شد",
    "core": "این پروتکل پورت ندارد؛ روشن‌بودن هسته بررسی شد",
}
_DEPTH_EN = {
    "handshake": "connection + protocol handshake verified",
    "connect": "TCP connection verified (protocol stays silent without credentials)",
    "listener": "protocol never answers unauthenticated probes; listening socket verified",
    "core": "port-less protocol; running core verified",
}


def _check(key: str, ok: bool, label_fa: str, label_en: str,
           detail: str = "") -> dict[str, Any]:
    return {"key": key, "ok": bool(ok), "label_fa": label_fa,
            "label_en": label_en, "detail": detail}


def evaluate(*, core_id: str, core_name: str, tag: str, protocol: str,
             port: int | None, entry: dict, core_state: str | None,
             listeners: list[dict], probes: dict[str, Any]) -> dict[str, Any]:
    """Pure verdict from gathered facts (unit-testable without sockets)."""
    checks: list[dict[str, Any]] = []
    sockets = plan_sockets(protocol, port, entry)
    listen = str(entry.get("listen") or "") or None
    running = core_state == "running"
    checks.append(_check(
        "core_running", running,
        f"هستهٔ {core_name} روشن است" if running
        else f"هستهٔ {core_name} روشن نیست",
        f"core {core_name} is running" if running
        else f"core {core_name} is not running",
        core_state or "unknown"))

    depth = "core"
    failed_reason: tuple[str, str] | None = None
    if not running:
        failed_reason = (
            f"هستهٔ {core_name} خاموش است، پس این اینباند هم کار نمی‌کند. "
            "اول از صفحهٔ «هسته‌ها» روشنش کن، بعد دوباره تست بگیر.",
            f"The {core_name} core is not running, so this inbound cannot "
            "work. Start it from the Cores page, then test again.")

    for sock in sockets:
        present = listener_present(listeners, sock["proto"], sock["port"],
                                   listen)
        checks.append(_check(
            f"listen_{sock['proto']}_{sock['port']}", present,
            f"روی پورت {sock['port']} ({sock['proto'].upper()}) گوش می‌دهد"
            if present else
            f"هیچ برنامه‌ای روی پورت {sock['port']} ({sock['proto'].upper()}) گوش نمی‌دهد",
            f"listening on {sock['proto'].upper()} {sock['port']}" if present
            else f"nothing listening on {sock['proto'].upper()} {sock['port']}"))
        if present and depth == "core":
            depth = "listener"
        if not present and failed_reason is None:
            failed_reason = (
                f"هسته روشن است ولی این اینباند روی پورت {sock['port']} "
                "بالا نیامده. یک بار هسته را ری‌استارت کن؛ اگر باز هم "
                "قرمز بود، لاگ همان هسته را ببین — معمولاً پورت اشغال "
                "است یا گواهی/تنظیمات اینباند خطا دارد.",
                f"The core is running but this inbound never came up on "
                f"port {sock['port']}. Restart the core once; if it stays "
                "red, read that core's log — usually the port is taken or "
                "the certificate/settings are wrong.")

    tcp = probes.get("tcp")
    if tcp is not None:
        checks.append(_check(
            "tcp_connect", tcp["ok"],
            "اتصال به اینباند برقرار شد" if tcp["ok"]
            else "اتصال به اینباند برقرار نشد",
            "TCP connection accepted" if tcp["ok"]
            else "TCP connection failed",
            f"{tcp.get('latency_ms')} ms" if tcp["ok"]
            else str(tcp.get("detail") or "")))
        if tcp["ok"]:
            depth = "connect"
        elif failed_reason is None:
            failed_reason = (
                "پورت گوش می‌دهد ولی اتصال قبول نمی‌کند؛ هسته احتمالاً "
                "گیر کرده. یک بار ری‌استارتش کن.",
                "The port is listening but refuses connections; the core "
                "is likely wedged. Restart it once.")

    tls = probes.get("tls")
    if tls is not None:
        checks.append(_check(
            "tls_handshake", tls["ok"],
            "دست‌دادن TLS کامل شد" if tls["ok"]
            else "دست‌دادن TLS کامل نشد",
            "TLS handshake completed" if tls["ok"]
            else "TLS handshake failed",
            str(tls.get("tls_version") or tls.get("detail") or "")))
        if tls["ok"]:
            depth = "handshake"
        elif failed_reason is None:
            failed_reason = (
                "اتصال برقرار شد ولی دست‌دادن TLS کامل نشد؛ گواهی یا "
                "تنظیمات امنیتی (TLS/REALITY) این اینباند مشکل دارد. "
                "گواهی و نام دامنه (SNI) را بررسی کن.",
                "Connected, but the TLS handshake did not complete; the "
                "certificate or TLS/REALITY settings of this inbound are "
                "wrong. Check the certificate and SNI.")

    app = probes.get("app")
    if app is not None:
        checks.append(_check(
            "protocol_answer", app["ok"],
            "خودِ پروتکل جواب داد" if app["ok"]
            else "پروتکل جواب درستی نداد",
            "protocol answered" if app["ok"]
            else "protocol did not answer correctly",
            str(app.get("detail") or "")))
        if app["ok"]:
            depth = "handshake"
        elif failed_reason is None:
            failed_reason = (
                "پورت باز است ولی چیزی که جواب می‌دهد این پروتکل نیست؛ "
                "احتمالاً برنامهٔ دیگری این پورت را گرفته. پورت اینباند "
                "را عوض کن و دوباره تست بگیر.",
                "The port answers, but not with this protocol; another "
                "program probably owns the port. Change the inbound port "
                "and test again.")

    ok = failed_reason is None and all(c["ok"] for c in checks)
    if ok:
        where = f" روی پورت {port}" if port else ""
        message_fa = f"درست ساخته شد ✓ اینباند «{tag}»{where} پاسخ می‌دهد."
        message_en = f"Created correctly ✓ inbound \"{tag}\" is answering" \
                     + (f" on port {port}." if port else ".")
        reason_fa = _DEPTH_FA[depth]
        reason_en = _DEPTH_EN[depth]
    else:
        message_fa = f"اینباند «{tag}» هنوز کار نمی‌کند ✗"
        message_en = f"Inbound \"{tag}\" is not working yet ✗"
        reason_fa, reason_en = failed_reason or (_DEPTH_FA[depth],
                                                  _DEPTH_EN[depth])
    return {
        "ok": ok,
        "status": "ok" if ok else "failed",
        "core_id": core_id, "core_name": core_name, "tag": tag,
        "protocol": protocol, "port": port,
        "depth": depth,
        "message_fa": message_fa, "message_en": message_en,
        "reason_fa": reason_fa, "reason_en": reason_en,
        "checks": checks,
        "sockets": sockets,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


# --------------------------------------------------------------------- #
# live orchestration
# --------------------------------------------------------------------- #

async def _resolve(runtime, core_id: str, tag: str):
    """(catalog inbound, studio entry, core name) or (None, {}, core_id)."""
    from app.platform.inbounds import catalog as _catalog

    entry: dict[str, Any] = {}
    try:
        doc = await runtime.studio_store.get_document(core_id)
    except Exception:  # noqa: BLE001
        doc = None
    if isinstance(doc, dict):
        for item in doc.get("inbounds") or []:
            if isinstance(item, dict) and str(item.get("tag")) == tag:
                entry = item
                break
    for group in await _catalog(runtime):
        if group.core_id != core_id:
            continue
        for inbound in group.inbounds:
            if inbound.tag == tag:
                return inbound, entry, group.name
    return None, entry, core_id


async def self_test(runtime, core_id: str, tag: str,
                    wait_seconds: float = 0.0) -> dict[str, Any]:
    """Verify one inbound on the master. ``wait_seconds`` polls while a
    just-applied core is still restarting (create/edit flow)."""
    inbound, entry, core_name = await _resolve(runtime, core_id, tag)
    if inbound is None:
        return {
            "ok": False, "status": "not_found", "core_id": core_id,
            "core_name": core_name, "tag": tag, "protocol": None,
            "port": None, "depth": "core",
            "message_fa": f"اینباند «{tag}» پیدا نشد ✗",
            "message_en": f"Inbound \"{tag}\" not found ✗",
            "reason_fa": "چنین اینباندی روی این هسته نیست؛ صفحه را "
                         "تازه کن و دوباره ببین.",
            "reason_en": "No such inbound on this core; refresh the page.",
            "checks": [], "sockets": [],
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    # placement: node-only inbounds correctly do not listen here
    try:
        from app.platform import inbound_targets

        mapping = inbound_targets.load_mapping(runtime.session_factory)
        targets = mapping.get(f"{core_id}:{tag}")
    except Exception:  # noqa: BLE001 — placement must never break the test
        targets = None
    if targets and "master" not in targets:
        return {
            "ok": None, "status": "node_only", "core_id": core_id,
            "core_name": core_name, "tag": tag,
            "protocol": inbound.protocol, "port": inbound.port,
            "depth": "core",
            "message_fa": f"اینباند «{tag}» روی نود اجرا می‌شود، نه روی این سرور",
            "message_en": f"Inbound \"{tag}\" runs on a node, not on this server",
            "reason_fa": "برای همین اینجا پورتی برای تست نیست؛ از روی "
                         "همان نود باید بررسی شود. این قرمز نیست.",
            "reason_en": "So there is no port to test here; it must be "
                         "checked on that node. This is not a failure.",
            "checks": [], "sockets": plan_sockets(
                inbound.protocol, inbound.port, entry),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    protocol = inbound.protocol or str(entry.get("protocol") or "")
    port = inbound.port or entry.get("port") or entry.get("listen_port")
    port = int(port) if port else None
    sockets = plan_sockets(protocol, port, entry)
    listen = str(entry.get("listen") or "") or None
    host = _connect_host(listen)
    deadline = time.monotonic() + max(0.0, min(float(wait_seconds), 15.0))

    while True:
        try:
            status = await runtime.core_manager.status(core_id, fresh=True)
            core_state = str(getattr(status.state, "value", status.state))
        except Exception:  # noqa: BLE001 — unknown core / probe failure
            core_state = None
        listeners = await asyncio.to_thread(read_listeners)
        missing = [s for s in sockets
                   if not listener_present(listeners, s["proto"],
                                           s["port"], listen)]
        if (not missing and core_state == "running") \
                or time.monotonic() >= deadline:
            break
        await asyncio.sleep(0.7)

    probes: dict[str, Any] = {}
    tcp_socks = [s for s in sockets if s["proto"] == "tcp"]
    udp_socks = [s for s in sockets if s["proto"] == "udp"]
    if tcp_socks and core_state == "running":
        target = tcp_socks[0]["port"]
        probes["tcp"] = await asyncio.to_thread(probe_tcp, host, target)
        if probes["tcp"]["ok"]:
            transport = str(entry.get("transport") or "").lower()
            stream = entry.get("streamSettings") or {}
            if not transport and isinstance(stream, dict):
                transport = str(stream.get("network") or "").lower()
            if security_of(protocol, entry) in ("tls", "reality"):
                probes["tls"] = await asyncio.to_thread(
                    probe_tls, host, target, sni_of(entry))
            else:
                app = await asyncio.to_thread(
                    probe_app_tcp, protocol, transport, host, target)
                if app is not None:
                    probes["app"] = app
    elif udp_socks and core_state == "running":
        app = await asyncio.to_thread(
            probe_udp_app, protocol, entry, host, udp_socks[0]["port"])
        if app is not None:
            probes["app"] = app

    result = evaluate(
        core_id=core_id, core_name=core_name, tag=tag, protocol=protocol,
        port=port, entry=entry, core_state=core_state,
        listeners=listeners, probes=probes)
    logger.info("inbound self-test %s/%s → %s (depth %s)",
                core_id, tag, result["status"], result["depth"])
    return result
