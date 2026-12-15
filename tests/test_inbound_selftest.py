"""Inbound self-test: socket plans per protocol, /proc parsing, probe
classification (mocked sockets — no localhost connections), verdicts."""
import socket
import struct
from unittest import mock

import pytest

from app.platform import inbound_selftest as st


# --------------------------------------------------------------------- #
# socket plans
# --------------------------------------------------------------------- #
@pytest.mark.parametrize("protocol,entry,expected", [
    ("wireguard", {}, [("udp", 51820)]),
    ("amneziawg", {}, [("udp", 51820)]),
    ("hysteria2", {}, [("udp", 51820)]),
    ("tuic", {}, [("udp", 51820)]),
    ("masque", {}, [("udp", 51820)]),
    ("l2tp", {}, [("udp", 51820)]),
    ("ssh", {}, [("tcp", 51820)]),
    ("pptp", {}, [("tcp", 51820)]),
    ("sstp", {}, [("tcp", 51820)]),
    ("mtproto", {}, [("tcp", 51820)]),
    ("anytls", {}, [("tcp", 51820)]),
    ("openconnect", {}, [("tcp", 51820), ("udp", 51820)]),
    ("trusttunnel", {}, [("tcp", 51820), ("udp", 51820)]),
    ("ovpn", {"transport": "udp"}, [("udp", 51820)]),
    ("ovpn", {"transport": "tcp"}, [("tcp", 51820)]),
    ("ovpn", {}, [("udp", 51820)]),
    ("mieru", {"transport": "udp"}, [("udp", 51820)]),
    ("mieru", {"transport": "tcp"}, [("tcp", 51820)]),
    ("udp-obfs", {}, [("udp", 51820)]),
    ("ws", {}, [("tcp", 51820)]),
    ("tls", {}, [("tcp", 51820)]),
    ("fronted", {}, [("udp", 51820)]),
    ("vless", {"transport": "tcp"}, [("tcp", 51820)]),
    ("vless", {"transport": "ws"}, [("tcp", 51820)]),
    ("vless", {"transport": "grpc"}, [("tcp", 51820)]),
    ("vmess", {"transport": "kcp"}, [("udp", 51820)]),
    ("trojan", {}, [("tcp", 51820)]),
    ("shadowsocks", {"settings": {"network": "tcp,udp"}},
     [("tcp", 51820), ("udp", 51820)]),
    ("shadowsocks", {}, [("tcp", 51820)]),
    ("ikev2", {"nat_port": 4500}, [("udp", 51820), ("udp", 4500)]),
    ("gre", {}, []),
    ("etherip", {}, []),
])
def test_plan_sockets(protocol, entry, expected):
    got = [(s["proto"], s["port"])
           for s in st.plan_sockets(protocol, 51820, entry)]
    assert got == expected


def test_plan_sockets_xray_stream_settings():
    entry = {"streamSettings": {"network": "ws", "security": "tls",
                                "tlsSettings": {"serverName": "a.example"}}}
    assert st.plan_sockets("vless", 443, entry) == [
        {"proto": "tcp", "port": 443}]
    assert st.security_of("vless", entry) == "tls"
    assert st.sni_of(entry) == "a.example"


def test_security_and_sni_reality():
    entry = {"security": "reality", "sni": "www.example.com"}
    assert st.security_of("vless", entry) == "reality"
    assert st.sni_of(entry) == "www.example.com"
    assert st.security_of("vless", {"security": "none"}) == "none"
    assert st.security_of("openconnect", {}) == "tls"
    assert st.security_of("trojan", {}) == "tls"


# --------------------------------------------------------------------- #
# /proc/net parsing
# --------------------------------------------------------------------- #
TCP_DUMP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 ffff 100 0 0 10 0
   1: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 ffff 100 0 0 10 0
   2: 0100007F:1F41 0100007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 12347 1 ffff 100 0 0 10 0
"""
UDP6_DUMP = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000000000000000000000000000:CA6C 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 999 2 ffff 0
"""


def test_parse_proc_net_tcp_listen_only():
    rows = st.parse_proc_net(TCP_DUMP, "tcp")
    assert [(r["port"], r["address"]) for r in rows] == [
        (443, "0.0.0.0"), (8000, "127.0.0.1")]


def test_parse_proc_net_udp6_wildcard():
    rows = st.parse_proc_net(UDP6_DUMP, "udp")
    assert rows == [{"proto": "udp", "port": 51820, "address": "::"}]


def test_listener_present_address_matching():
    listeners = [{"proto": "tcp", "port": 443, "address": "0.0.0.0"},
                 {"proto": "udp", "port": 1194, "address": "10.0.0.5"}]
    assert st.listener_present(listeners, "tcp", 443, "0.0.0.0")
    assert st.listener_present(listeners, "tcp", 443, "10.0.0.5")
    assert st.listener_present(listeners, "udp", 1194, "10.0.0.5")
    assert not st.listener_present(listeners, "udp", 1194, "10.0.0.6")
    assert not st.listener_present(listeners, "tcp", 8443, None)


# --------------------------------------------------------------------- #
# probes (mocked transports)
# --------------------------------------------------------------------- #
def test_probe_app_tcp_ssh_banner():
    with mock.patch.object(st, "_tcp_exchange",
                           return_value=b"SSH-2.0-OpenSSH_9.6\r\n"):
        assert st.probe_app_tcp("ssh", "", "127.0.0.1", 2022)["ok"]
    with mock.patch.object(st, "_tcp_exchange", return_value=b"hello"):
        assert not st.probe_app_tcp("ssh", "", "127.0.0.1", 2022)["ok"]


def test_probe_app_tcp_http_and_socks5_and_ws():
    with mock.patch.object(st, "_tcp_exchange",
                           return_value=b"HTTP/1.1 407 Proxy Auth\r\n"):
        assert st.probe_app_tcp("http", "", "127.0.0.1", 8080)["ok"]
    with mock.patch.object(st, "_tcp_exchange", return_value=b"\x05\x00"):
        assert st.probe_app_tcp("socks5", "", "127.0.0.1", 1080)["ok"]
    with mock.patch.object(st, "_tcp_exchange",
                           return_value=b"HTTP/1.1 404 Not Found\r\n"):
        assert st.probe_app_tcp("vless", "ws", "127.0.0.1", 443)["ok"]
    # silent-by-design protocols have no greeting probe
    assert st.probe_app_tcp("vless", "tcp", "127.0.0.1", 443) is None
    assert st.probe_app_tcp("mtproto", "tcp", "127.0.0.1", 8585) is None


def test_probe_app_tcp_pptp_reply():
    reply = struct.pack(">HHI", 156, 2, 0x1A2B3C4D) + b"\x00" * 144
    with mock.patch.object(st, "_tcp_exchange", return_value=reply):
        assert st.probe_app_tcp("pptp", "", "127.0.0.1", 1723)["ok"]


def test_probe_udp_app_openvpn_and_quic():
    with mock.patch.object(st, "_udp_exchange",
                           return_value=bytes([8 << 3]) + b"\x00" * 20):
        assert st.probe_udp_app("ovpn", {}, "127.0.0.1", 1194)["ok"]
    with mock.patch.object(st, "_udp_exchange", return_value=None):
        assert st.probe_udp_app("ovpn", {}, "127.0.0.1", 1194) is None
    with mock.patch.object(st, "_udp_exchange",
                           return_value=b"\xc0\x00\x00\x00\x00"):
        assert st.probe_udp_app("hysteria2", {}, "127.0.0.1", 443)["ok"]
    # salamander obfs: never probed, listener depth only
    assert st.probe_udp_app("hysteria2", {"has_obfs": True},
                            "127.0.0.1", 443) is None
    # wireguard never answers unauthenticated probes
    assert st.probe_udp_app("wireguard", {}, "127.0.0.1", 51820) is None


def test_probe_tcp_refused():
    with mock.patch.object(socket, "create_connection",
                           side_effect=ConnectionRefusedError("refused")):
        assert not st.probe_tcp("127.0.0.1", 9)["ok"]


# --------------------------------------------------------------------- #
# verdicts
# --------------------------------------------------------------------- #
def _evaluate(**over):
    base = dict(core_id="xray", core_name="Xray", tag="t1",
                protocol="vless", port=443,
                entry={"transport": "tcp", "security": "reality",
                       "sni": "www.example.com"},
                core_state="running",
                listeners=[{"proto": "tcp", "port": 443,
                            "address": "0.0.0.0"}],
                probes={"tcp": {"ok": True, "latency_ms": 1},
                        "tls": {"ok": True, "tls_version": "TLSv1.3"}})
    base.update(over)
    return st.evaluate(**base)


def test_verdict_green_handshake():
    result = _evaluate()
    assert result["ok"] is True and result["status"] == "ok"
    assert result["depth"] == "handshake"
    assert "درست ساخته شد" in result["message_fa"]
    assert all(c["ok"] for c in result["checks"])


def test_verdict_red_core_stopped():
    result = _evaluate(core_state="stopped", listeners=[], probes={})
    assert result["ok"] is False
    assert "خاموش است" in result["reason_fa"]


def test_verdict_red_nothing_listening():
    result = _evaluate(listeners=[], probes={})
    assert result["ok"] is False
    assert "بالا نیامده" in result["reason_fa"]


def test_verdict_red_tls_broken():
    result = _evaluate(probes={"tcp": {"ok": True, "latency_ms": 1},
                               "tls": {"ok": False, "detail": "alert"}})
    assert result["ok"] is False
    assert "TLS" in result["reason_fa"]


def test_verdict_wireguard_listener_depth_honest():
    result = _evaluate(
        core_id="wireguard", core_name="WireGuard", protocol="wireguard",
        port=51820, entry={},
        listeners=[{"proto": "udp", "port": 51820, "address": "::"}],
        probes={})
    assert result["ok"] is True and result["depth"] == "listener"
    assert "جواب نمی‌دهد" in result["reason_fa"]


def test_verdict_gre_core_depth():
    result = _evaluate(protocol="gre", port=None, entry={},
                       listeners=[], probes={})
    assert result["ok"] is True and result["depth"] == "core"
