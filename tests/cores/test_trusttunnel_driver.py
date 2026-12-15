"""TrustTunnel core — TOML rendering, cert/link, stats parsing, provisioning."""
from __future__ import annotations

import asyncio
import base64
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.cores.drivers.trusttunnel.backend import (  # noqa: E402
    TT_TARBALL_SHA256,
    LocalTrustTunnelBackend,
    build_trusttunnel_link,
    check_trusttunnel_configs,
    metrics_port_for,
    parse_trusttunnel_clients,
    render_trusttunnel_configs,
    resolve_hostname,
    toml_quote,
)
from app.cores.drivers.trusttunnel.driver import TrustTunnelDriver  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.fakes import FakeTrustTunnelBackend  # noqa: E402

INBOUND = {"tag": "trusttunnel-443", "protocol": "trusttunnel",
           "listen": "0.0.0.0", "port": 443, "hostname": ""}


def _render(tmp: str):
    return render_trusttunnel_configs(
        INBOUND,
        [{"account_id": "7.alice", "password": 'p"w\\x'},
         {"account_id": "8.bob", "password": ""}],
        work_dir_for=lambda tag: f"{tmp}/{tag}")


def test_render_configs() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        files = _render(tmp)
        check_trusttunnel_configs(files)  # must not raise
        vpn = files["vpn.toml"]
        assert "[listen_protocols.http1]" in vpn
        assert "[listen_protocols.http2]" in vpn
        assert "[listen_protocols.quic]" in vpn
        assert "per_client_metrics = true" in vpn
        assert "127.0.0.1:" in vpn  # metrics loopback only
        assert "allow_private_network_connections = false" in vpn
        hosts = files["hosts.toml"]
        assert 'hostname = "localhost"' in hosts  # IP listen → localhost SNI
        cred = files["credentials.toml"]
        assert cred.count("[[client]]") == 1  # passwordless bob omitted
        assert toml_quote('p"w\\x') in cred  # escaped, never raw


def test_hostname_resolution() -> None:
    assert resolve_hostname({**INBOUND, "hostname": "vpn.example.com"}) \
        == "vpn.example.com"
    assert resolve_hostname(INBOUND, "vpn.example.com") == "vpn.example.com"
    assert resolve_hostname(INBOUND, "203.0.113.7") == "localhost"  # IP ≠ SNI
    assert resolve_hostname(INBOUND) == "localhost"


def test_parse_clients_swapped_directions_and_anonymous_rows() -> None:
    text = ('[{"username":"7.alice","ip":null,"sessions":2,'
            '"inbound":306000,"outbound":1200},'
            '{"username":"","ip":"127.0.0.1","sessions":2,'
            '"inbound":0,"outbound":0}]')
    counters, sessions = parse_trusttunnel_clients(text)
    # v1.3.1 empirical mapping: endpoint inbound = panel DOWN, outbound = UP
    assert counters == {"7.alice": (1200, 306000)}
    assert sessions == {"7.alice": 2}


def _decode_tlv(link: str) -> dict[int, bytes]:
    raw = base64.urlsafe_b64decode(link[len("tt://?"):] + "==")
    out: dict[int, bytes] = {}
    i = 0

    def varint() -> int:
        nonlocal i
        first = raw[i]
        i += 1
        length = 1 << (first >> 6)
        value = first & 0x3F
        for _ in range(length - 1):
            value = (value << 8) | raw[i]
            i += 1
        return value

    while i < len(raw):
        tag = varint()
        size = varint()
        out[tag] = raw[i:i + size]
        i += size
    return out


def test_tt_link_roundtrip() -> None:
    link = build_trusttunnel_link(
        "vpn.example.com", "vpn.example.com:443", "7.alice", "pw",
        b"\x01\x02\x03", name="trusttunnel-443")
    assert link.startswith("tt://?")
    fields = _decode_tlv(link)
    assert fields[0x01] == b"vpn.example.com"
    assert fields[0x05] == b"7.alice"
    assert fields[0x06] == b"pw"
    assert fields[0x02] == b"vpn.example.com:443"
    assert fields[0x08] == b"\x01\x02\x03"
    assert fields[0x0C] == b"trusttunnel-443"


def _driver(tmp: str):
    backend = FakeTrustTunnelBackend(work_dir=tmp)
    driver = TrustTunnelDriver(settings={
        "work_dir": tmp, "advertise_host": "vpn.example.test",
        "inbounds": [dict(INBOUND)]}, backend=backend)
    return driver, backend


def _account() -> UserAccount:
    return UserAccount(user_id=7, username="alice", account_id="7.alice",
                       protocol="trusttunnel", settings={"password": "pw-tt"})


def test_provisioning_usage_online_and_link() -> None:
    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            account = _account()
            await driver.create_account(account)
            assert backend.accounts["7.alice"]["password"] == "pw-tt"
            await driver.start()
            backend.clients = {"7.alice": (500, 2000)}
            backend.sessions = {"7.alice": 1}
            first = await driver.get_usage()
            assert [(r.uplink_bytes, r.downlink_bytes) for r in first] == [(500, 2000)]
            assert await driver.get_usage() == []  # counted exactly once
            online = await driver.get_online_devices()
            assert len(online) == 1 and online[0].ip is None
            assert online[0].metadata == {"sessions": 1}
            config = await driver.build_client_config(account)
            assert config.payload["url"].startswith("tt://?")
            fields = _decode_tlv(config.payload["url"])
            assert fields[0x05] == b"7.alice" and fields[0x08] == b"fake-cert-der"
            await driver.suspend_account("7.alice")
            assert driver._persisted_accounts() == []
            await driver.delete_account("7.alice")
            assert backend.accounts == {}

    asyncio.run(run())


def test_real_backend_cert_and_render(tmp_path=None) -> None:
    # the real backend mints a persisted self-signed cert (openssl) and
    # renders configs that pass the pre-flight check
    import tempfile as _tf
    with _tf.TemporaryDirectory() as tmp:
        backend = LocalTrustTunnelBackend({"work_dir": tmp})
        der = backend.ensure_cert("trusttunnel-443", "localhost")
        assert der and len(der) > 100
        assert backend.ensure_cert("trusttunnel-443", "localhost") == der
        files = backend.write_config(
            [dict(INBOUND)], [{"account_id": "7.alice", "password": "pw"}])
        check_trusttunnel_configs(files["trusttunnel-443"])
        assert metrics_port_for("trusttunnel-443") >= 31000


def test_install_pin_is_recorded() -> None:
    assert len(TT_TARBALL_SHA256["amd64"]) == 64
    assert len(TT_TARBALL_SHA256["arm64"]) == 64


def test_validate_rejects_ip_hostname() -> None:
    driver, _ = _driver("/tmp/zg-tt-validate")
    errors = driver.validate_studio_document({"inbounds": [
        {"tag": "a", "protocol": "trusttunnel", "port": 443,
         "hostname": "203.0.113.7"},
        {"tag": "b", "protocol": "trusttunnel", "port": 443},
    ]})
    assert any("DNS" in e for e in errors)
    assert any("more than one" in e for e in errors)
