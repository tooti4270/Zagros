"""Speedfix1: lossy-path speed defaults across cores (13 Dec audit)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def test_trusttunnel_h2_window_not_capped():
    from app.cores.drivers.trusttunnel.backend import render_trusttunnel_configs
    files = render_trusttunnel_configs(
        {"tag": "tt", "port": 9443, "listen": "0.0.0.0"},
        [{"account_id": "1.a", "password": "pw"}],
        work_dir_for=lambda tag: "/tmp/tt",
        advertise_host="vpn.example.test")
    vpn = files["vpn.toml"]
    assert "initial_stream_window_size = 4194304" in vpn
    assert "max_frame_size = 262144" in vpn
    assert "upload_buffer_size = 262144" in vpn


def test_mieru_default_transport_and_udp_link():
    from app.cores.drivers.mieru.driver import DEFAULT_INBOUNDS, MieruDriver
    from app.cores.types import UserAccount
    assert DEFAULT_INBOUNDS[0]["transport"] == "tcp+udp"
    drv = MieruDriver.__new__(MieruDriver)
    acc = UserAccount(user_id=1, username="a", account_id="1.a",
                      protocol="mieru", settings={"password": "pw"})
    link = drv._link_for(acc, {"port": 12012, "transport": "tcp+udp",
                               "tag": "mieru-12012"}, "vpn.example.test")
    assert "protocol=UDP" in link


def test_wireguard_mtu_default_1280():
    from app.cores.drivers.wireguard.driver import WireGuardDriver
    listener = WireGuardDriver._normalize_listener(
        {"tag": "wireguard", "port": 51820}, {}, 0)
    assert listener["mtu"] == 1280


def test_delivery_tuic_and_vless_params():
    from app.cores.delivery import share_url_for_outbound
    tuic = share_url_for_outbound(
        {"type": "tuic", "server": "h", "server_port": 5443,
         "uuid": "u", "password": "p",
         "tls": {"enabled": True, "server_name": "h"}}, "t")
    assert "congestion_control=bbr" in tuic
    assert "udp_relay_mode=native" in tuic
    assert "alpn=h3" in tuic
    vless = share_url_for_outbound(
        {"type": "vless", "server": "h", "server_port": 443, "uuid": "u",
         "tls": {"enabled": False}}, "t")
    assert "packetEncoding=xudp" in vless


def test_hostengine_tuic_defaults():
    from app.portal.hostengine import _emit
    from app.utils.shareurl import OutboundKind, ParsedShareURL
    link = _emit(ParsedShareURL(
        kind=OutboundKind.TUIC, protocol="tuic",
        settings={"uuid": "u", "password": "p", "server": "h",
                  "server_port": 5443}), "t")
    assert "congestion_control=bbr" in link
    assert "udp_relay_mode=native" in link
    assert "alpn=h3" in link


def test_hy2_quic_windows_rendered():
    from app.cores.drivers.hysteria2_apernet.backend import render_server_config
    text = render_server_config(
        {"tag": "hy2", "port": 8443, "listen": "0.0.0.0"},
        {"obfs_password": "x", "stats_secret": "y"},
        auth_url="http://127.0.0.1/auth", cert_path="/c.pem",
        key_path="/k.pem", stats_port=57365)
    assert "initStreamReceiveWindow: 8388608" in text
    assert "maxConnReceiveWindow: 20971520" in text
    assert "disablePathMTUDiscovery: true" in text
    assert "udpIdleTimeout: 180s" in text


def test_sysctl_profile_shipped():
    text = (ROOT / "scripts/99-zagros-speed.conf").read_text()
    for needle in ("tcp_congestion_control = bbr",
                   "tcp_notsent_lowat = 524288",
                   "tcp_slow_start_after_idle = 0",
                   "tcp_mtu_probing = 1",
                   "tcp_wmem = 4096 65536 16777216",
                   "rmem_default = 4194304",
                   "wmem_default = 4194304",
                   "nf_conntrack_udp_timeout = 300",
                   "nf_conntrack_udp_timeout_stream = 600"):
        assert needle in text
