"""Host-bound socket probe — what is already listening on THIS host.

The panel's listener-collision model only knows about sockets the panel
itself manages. A port can also be held by something outside the panel
(a DNS stub resolver on UDP 53, a system sshd, another stack): creating
an inbound there materializes fine and then fails at bind time — or
worse, silently never listens. Probing ``/proc/net`` before an apply
lets the manager refuse such an inbound up front with a clear message.

Best-effort by design: an unreadable ``/proc`` (non-Linux, restricted
container) yields an empty set and the apply proceeds exactly as
before — the probe must never wedge unrelated lifecycle work.
"""
from __future__ import annotations

import ipaddress
import logging

logger = logging.getLogger("zagros.cores.hostports")

#: (transport, address, port) for every bound socket on this host.
BoundSocket = tuple[str, str, int]

_WILDCARDS = {"0.0.0.0", "::", "*", ""}


def _decode_ipv4(hex_ip: str) -> str:
    raw = bytes.fromhex(hex_ip)
    return str(ipaddress.IPv4Address(raw[::-1]))


def _decode_ipv6(hex_ip: str) -> str:
    raw = bytes.fromhex(hex_ip)
    # /proc/net/tcp6 prints four 32-bit words, each little-endian.
    fixed = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return str(ipaddress.IPv6Address(fixed))


def bound_sockets(proc_root: str = "/proc/net") -> set[BoundSocket]:
    """Bound (transport, address, port) triples from /proc/net.

    TCP counts only LISTEN sockets (state 0A); UDP counts every bound
    socket (a connected UDP socket still owns its local port).
    """
    out: set[BoundSocket] = set()
    for name, transport, v6 in (("tcp", "tcp", False), ("tcp6", "tcp", True),
                                ("udp", "udp", False), ("udp6", "udp", True)):
        try:
            with open(f"{proc_root}/{name}", encoding="utf-8") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4:
                continue
            local, state = fields[1], fields[3]
            if transport == "tcp" and state != "0A":
                continue
            hex_ip, _, hex_port = local.rpartition(":")
            try:
                port = int(hex_port, 16)
                address = _decode_ipv6(hex_ip) if v6 else _decode_ipv4(hex_ip)
            except (ValueError, ipaddress.AddressValueError):
                continue
            if port:
                out.add((transport, address, port))
    return out


#: Protocols whose listener transport is fixed regardless of document
#: shape; everything else defaults to TCP unless the inbound row says
#: otherwise (transport/proto/network fields win when present).
_UDP_PROTOCOLS = {
    "wireguard", "amneziawg", "ikev2", "gre", "l2tp", "l2tp_raw",
    "tuic", "hysteria2", "hy2", "openvpn", "ovpn",
}
_DUAL_PROTOCOLS = {"openconnect"}  # TLS (tcp) + DTLS (udp) on one port


def transports_for_protocol(protocol: str) -> list[str]:
    """Listener transports a protocol binds (Task D: port claims are
    (transport, port) — TCP 443 telegram-web and UDP 443 Hysteria2
    coexist; a transport-blind taken-set reverted hy2 to 8443)."""
    p = str(protocol or "").lower()
    if p in _DUAL_PROTOCOLS:
        return ["tcp", "udp"]
    if p in _UDP_PROTOCOLS:
        return ["udp"]
    return ["tcp"]


def candidate_claims(core_id: str, document: dict) -> list:
    """Listener claims a candidate studio document WOULD introduce.

    Parsed generically from the document's inbound rows so the manager
    can refuse a foreign-bound port BEFORE materializing — a running
    core would otherwise fail inside its driver with raw engine logs
    (and may leave the rejected config rendered on disk). Rows without
    a usable port are skipped; the post-apply claim check remains the
    authority for anything this parser cannot see.
    """
    from app.cores.types import ListenerClaim

    claims = []
    for row in (document or {}).get("inbounds") or []:
        if not isinstance(row, dict):
            continue
        port = row.get("port", row.get("listen_port"))
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        protocol = str(row.get("protocol") or row.get("type")
                       or core_id).lower()
        explicit = str(row.get("transport") or row.get("proto")
                       or row.get("network") or "").lower()
        if explicit in ("tcp", "udp"):
            transports = [explicit]
        else:
            transports = transports_for_protocol(protocol)
        address = str(row.get("listen") or row.get("address")
                      or "0.0.0.0")
        # sing-box rows carry the bind address in "listen" and the
        # tunnel subnet in "address" for some protocols; a CIDR is
        # never a bind address.
        if "/" in address:
            address = "0.0.0.0"
        label = str(row.get("tag") or protocol)
        for transport in transports:
            claims.append(ListenerClaim(
                core_id=core_id, protocol=protocol,
                transport=transport, address=address,
                port=port, label=label))
    return claims


def host_conflicts(claims, bound: set[BoundSocket],
                   modelled: set[tuple[str, int]]) -> list[str]:
    """Human-readable conflicts between candidate claims and host sockets.

    ``modelled`` holds (transport, port) pairs the panel already manages
    (this core's previous claims + every other core's): a socket bound
    for one of those is the panel's own listener, not a foreign holder.
    """
    messages: list[str] = []
    for claim in claims:
        transport = str(claim.transport or "tcp").lower()
        if (transport, claim.port) in modelled:
            continue
        claim_addr = (claim.address or "").strip()
        for b_transport, b_addr, b_port in sorted(bound):
            if b_transport != transport or b_port != claim.port:
                continue
            if (claim_addr in _WILDCARDS or b_addr in _WILDCARDS
                    or claim_addr == b_addr):
                messages.append(
                    f"core '{claim.core_id}' inbound '{claim.label}' "
                    f"({claim.protocol}/{transport} "
                    f"{claim.address}:{claim.port}) cannot bind: "
                    f"{transport}/{claim.port} is already bound on this "
                    f"host ({b_addr}) by a process outside the panel — "
                    f"pick another port or free it first")
                break
    return messages
