"""Host-bound port probe — refuse inbounds on ports held outside the panel.

Regression class: stock WireGuard cannot bind UDP 53 where a DNS stub
holds it; the inbound materialized and failed at bind time with no
clear operator message. The manager now snapshots /proc/net before an
apply and refuses NEW claims that collide with foreign-bound sockets.
"""
from __future__ import annotations

import sys
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.cores.hostports import bound_sockets, host_conflicts  # noqa: E402
from app.cores.types import ListenerClaim  # noqa: E402

_HEADER = ("  sl  local_address rem_address   st tx_queue rx_queue "
           "tr tm->when retrnsmt   uid  timeout inode\n")


def _proc(tmp_path, udp=(), tcp=(), udp6=(), tcp6=()):
    root = tmp_path / "net"
    root.mkdir()
    for name, rows in (("udp", udp), ("tcp", tcp),
                       ("udp6", udp6), ("tcp6", tcp6)):
        (root / name).write_text(_HEADER + "".join(rows))
    return str(root)


def _row(local: str, state: str = "07") -> str:
    return (f"   0: {local} 00000000:0000 {state} 00000000:00000000 "
            f"00:00000000 00000000     0        0 12345\n")


def _claim(port=53, transport="udp", address="0.0.0.0", label="wg53"):
    return ListenerClaim(core_id="wireguard", protocol="wireguard",
                         transport=transport, address=address,
                         port=port, label=label)


def test_bound_sockets_parses_proc_net(tmp_path):
    # 127.0.0.53:53 udp (systemd-resolved stub), 0.0.0.0:22 tcp listen,
    # one established tcp (state 01) that must NOT count
    root = _proc(
        tmp_path,
        udp=[_row("3500007F:0035")],
        tcp=[_row("00000000:0016", "0A"), _row("0100007F:1F90", "01")],
        udp6=[_row("00000000000000000000000000000000:0035")],
    )
    bound = bound_sockets(root)
    assert ("udp", "127.0.0.53", 53) in bound
    assert ("udp", "::", 53) in bound
    assert ("tcp", "0.0.0.0", 22) in bound
    assert all(port != 8080 for _, _, port in bound)


def test_missing_proc_is_empty_not_fatal(tmp_path):
    assert bound_sockets(str(tmp_path / "nope")) == set()


def test_foreign_bound_port_conflicts():
    bound = {("udp", "127.0.0.53", 53)}
    msgs = host_conflicts([_claim()], bound, modelled=set())
    assert len(msgs) == 1
    assert "udp/53" in msgs[0] and "outside the panel" in msgs[0]


def test_modelled_port_is_not_foreign():
    # the panel's own listener (already claimed before the apply)
    bound = {("udp", "0.0.0.0", 51820)}
    msgs = host_conflicts([_claim(port=51820)], bound,
                          modelled={("udp", 51820)})
    assert msgs == []


def test_specific_address_avoids_stub():
    bound = {("udp", "127.0.0.53", 53)}
    msgs = host_conflicts([_claim(address="192.0.2.10")], bound,
                          modelled=set())
    assert msgs == []


def test_wildcard_holder_blocks_specific_claim():
    bound = {("udp", "0.0.0.0", 53)}
    msgs = host_conflicts([_claim(address="192.0.2.10")], bound,
                          modelled=set())
    assert len(msgs) == 1


def test_transport_must_match():
    bound = {("tcp", "0.0.0.0", 53)}
    assert host_conflicts([_claim()], bound, modelled=set()) == []


def test_candidate_claims_from_document():
    from app.cores.hostports import candidate_claims

    doc = {"inbounds": [
        {"tag": "socks-in", "type": "socks", "listen_port": 8000},
        {"tag": "wg53", "protocol": "wireguard", "port": 53,
         "address": "10.9.0.0/24"},
        {"tag": "ovpn-tcp", "protocol": "openvpn", "port": 443,
         "proto": "tcp"},
        {"tag": "oc", "protocol": "openconnect", "port": 10443},
        {"tag": "noport", "protocol": "vless"},
    ]}
    claims = candidate_claims("sing-box", doc)
    by_tag = {}
    for claim in claims:
        by_tag.setdefault(claim.label, []).append(
            (claim.transport, claim.port, claim.address))
    assert by_tag["socks-in"] == [("tcp", 8000, "0.0.0.0")]
    assert by_tag["wg53"] == [("udp", 53, "0.0.0.0")]
    assert by_tag["ovpn-tcp"] == [("tcp", 443, "0.0.0.0")]
    assert sorted(by_tag["oc"]) == [("tcp", 10443, "0.0.0.0"),
                                     ("udp", 10443, "0.0.0.0")]
    assert "noport" not in by_tag
