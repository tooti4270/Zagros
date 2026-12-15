"""AmneziaWG driver tests — the WireGuard family's obfuscated member:

  * AWG 1.0 parameter model: defaults, minted magic headers, validation
    (ranges, Jmin < Jmax, S1+56 != S2, H1-H4 unique/in-range)
  * server + client config rendering carries Jc/Jmin/Jmax/S1/S2/H1-H4,
    and `strip_config` keeps them for `awg syncconf`
  * studio apply of an `amneziawg` inbound + export round-trip
  * per-user peer provisioning on the AWG interface (create / suspend)
  * usage deltas from `awg show all dump` peer stats, counted once
  * delivery profile + client config are labelled amneziawg
  * wizard blueprint + core metadata list the amneziawg member

Run: pytest tests/cores/test_amneziawg_driver.py -v
"""
from __future__ import annotations

import asyncio
import sys
import tempfile
import time
import types as _types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.wireguard import (  # noqa: E402
    AwgParams,
    WireGuardDriver,
    parse_wg_dump,
    render_client,
    render_interface,
    strip_config,
)
from app.cores.drivers.wireguard.wgtool import DesiredPeer  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402

KEY_SERVER = "SERVER" + "C" * 37 + "="
NOW = int(time.time())

AWG_SETTINGS = {
    "awg_jc": 5, "awg_jmin": 10, "awg_jmax": 90,
    "awg_s1": 20, "awg_s2": 30,
    "awg_h1": 111111, "awg_h2": 222222, "awg_h3": 333333, "awg_h4": 444444,
}
AWG_LINES = [
    "Jc = 5", "Jmin = 10", "Jmax = 90", "S1 = 20", "S2 = 30",
    "H1 = 111111", "H2 = 222222", "H3 = 333333", "H4 = 444444",
]


class FakeAwgBackend:
    """Fake backend with the awg tool shape (same dump format as wg)."""

    def __init__(self, dump_text: str = "", *, settings=None, family=None):
        self.dump_text = dump_text
        self.settings = settings or {"interface": "mzawg0"}
        self.interface = self.settings.get("interface", "mzawg0")
        self.synced: list[str] = []
        self.up_calls: list[str] = []
        self.down_calls = 0
        self.running = True
        self._key_counter = 0
        self.family = family if family is not None else []
        self.family.append(self)

    def for_listener(self, settings):
        child = FakeAwgBackend(self.dump_text, settings=settings, family=self.family)
        child.running = self.running
        return child

    def is_installed(self) -> bool:
        return True

    def install_packages(self) -> str:
        return "installed-fake"

    def ensure_server_keys(self) -> tuple[str, str]:
        return ("SERVER_PRIVATE", KEY_SERVER)

    def generate_keypair(self) -> tuple[str, str]:
        self._key_counter += 1
        pub = ("K%d" % self._key_counter).ljust(43, "K") + "="
        return (f"private-{self._key_counter}", pub)

    def generate_preshared(self) -> str:
        return "P".ljust(43, "S") + "="

    def up(self, config_text: str) -> None:
        self.up_calls.append(config_text)
        self.running = True

    def sync(self, config_text: str) -> None:
        self.synced.append(config_text)

    def down(self) -> None:
        self.down_calls += 1
        self.running = False

    def is_running(self) -> bool:
        return self.running

    def dump(self):
        return parse_wg_dump(self.dump_text)

    def version(self) -> str | None:
        return "v1.0.20210914"

    def logs(self, tail: int = 200):
        return ["amneziawg: fake log"]

    def metrics(self):
        from app.cores.types import CoreMetrics

        return CoreMetrics(active_accounts=len({p.public_key for p in self.dump().peers}))


def _account(name: str = "alice", protocol: str = "amneziawg") -> UserAccount:
    return UserAccount(
        user_id=1, username=name, account_id=f"1.{name}",
        protocol=protocol, enabled=True, settings={},
    )


def _driver(tmp: str | None = None, dump: str = ""):
    backend = FakeAwgBackend(dump)
    # single-inbound flat shape: the legacy flat settings ARE the listener
    settings: dict[str, Any] = {
        "work_dir": tmp or tempfile.mkdtemp(prefix="mzawg-test-"),
        "advertise_host": "127.0.0.1",
        "allow_loopback_advertise": True,
        "protocol": "amneziawg", "interface": "mzawg0",
        "port": 51821, "subnet": "10.77.77.0/24", **AWG_SETTINGS,
    }
    return WireGuardDriver(settings, backend=backend), backend


# ---------------------------------------------------------------------- #
# parameter model                                                          #
# ---------------------------------------------------------------------- #

def test_awg_params_defaults_and_minted_headers() -> None:
    params = AwgParams.from_mapping({})
    assert (params.jc, params.jmin, params.jmax) == (4, 8, 80)
    headers = (params.h1, params.h2, params.h3, params.h4)
    assert len(set(headers)) == 4
    assert all(5 <= h <= 2_147_483_647 for h in headers)
    assert params.to_mapping()["awg_jc"] == 4


def test_awg_params_explicit_values_round_trip() -> None:
    params = AwgParams.from_mapping(AWG_SETTINGS)
    mapping = params.to_mapping()
    # the 1.0 subset round-trips exactly; 3.1 values are stored dormant
    assert {k: mapping[k] for k in AWG_SETTINGS} == AWG_SETTINGS
    assert mapping["awg_s3"] == 15 and mapping["awg_s4"] == 15
    assert params.ini_lines() == AWG_LINES


@pytest.mark.parametrize("bad", [
    {"awg_jc": 129},
    {"awg_jmin": 90, "awg_jmax": 90},
    {"awg_jmin": 10, "awg_jmax": 1281},
    {"awg_s1": 1133},
    {"awg_s2": 1189},
    {"awg_s1": 44, "awg_s2": 100},          # S1 + 56 == S2
    {"awg_h1": 4},
    {"awg_h1": 777, "awg_h2": 777},          # headers must be unique
])
def test_awg_params_validation(bad: dict) -> None:
    with pytest.raises(CoreError):
        AwgParams.from_mapping({**AWG_SETTINGS, **bad})


# ---------------------------------------------------------------------- #
# rendering                                                                #
# ---------------------------------------------------------------------- #

def test_render_interface_and_client_carry_awg_params() -> None:
    params = AwgParams.from_mapping(AWG_SETTINGS)
    peer = DesiredPeer(comment="1.alice", public_key="K" * 43 + "=",
                       allowed_ips=("10.77.77.2/32",))
    server = render_interface(
        private_key="PRIV", address="10.77.77.1/24", listen_port=51821,
        peers=[peer], awg=params)
    for line in AWG_LINES:
        assert line in server
    client = render_client(
        private_key="CPRIV", address="10.77.77.2/32",
        server_public_key=KEY_SERVER, endpoint_host="vpn.example.com",
        endpoint_port=51821, awg=params)
    for line in AWG_LINES:
        assert line in client
    # plain WireGuard rendering stays free of obfuscation lines
    plain = render_client(
        private_key="CPRIV", address="10.77.77.2/32",
        server_public_key=KEY_SERVER, endpoint_host="vpn.example.com",
        endpoint_port=51821)
    assert "Jc" not in plain and "H1" not in plain


def test_strip_config_keeps_awg_params_for_syncconf() -> None:
    params = AwgParams.from_mapping(AWG_SETTINGS)
    full = render_interface(
        private_key="PRIV", address="10.77.77.1/24", listen_port=51821,
        peers=[], awg=params)
    stripped = strip_config(full)
    for line in AWG_LINES:
        assert line in stripped


# ---------------------------------------------------------------------- #
# driver: provisioning, delivery, usage                                    #
# ---------------------------------------------------------------------- #

def test_awg_peer_provisioning_and_client_config() -> None:
    async def run() -> None:
        driver, backend = _driver()
        await driver.start()
        assert backend.up_calls, "AWG interface was not brought up"
        for line in AWG_LINES:
            assert line in backend.up_calls[0]

        account = _account()
        await driver.create_account(account)
        assert account.settings["address"] == "10.77.77.2/32"
        synced = backend.synced[-1]
        assert account.settings["public_key"] in synced
        for line in AWG_LINES:
            assert line in synced  # syncconf payload keeps obfuscation

        profile = driver.render_client_profile(account)
        for line in AWG_LINES:
            assert line in profile
        assert "Endpoint = 127.0.0.1:51821" in profile

        config = await driver.build_client_config(account)
        assert config.protocol == "amneziawg" and config.engine == "amneziawg"

        delivery = await driver.describe_delivery(account)
        assert delivery.sections[0].protocol == "amneziawg"
        assert "AmneziaWG" in delivery.sections[0].title
        assert delivery.sections[0].artifacts[0].content == profile

        await driver.suspend_account(account.account_id)
        assert account.settings["public_key"] not in backend.synced[-1]

    asyncio.run(run())


def test_awg_account_not_served_by_wireguard_listener() -> None:
    async def run() -> None:
        backend = FakeAwgBackend()
        backend.running = False
        settings: dict[str, Any] = {
            "work_dir": tempfile.mkdtemp(prefix="mzawg-test-"),
            "advertise_host": "127.0.0.1",
            "allow_loopback_advertise": True,
        }
        driver = WireGuardDriver(settings, backend=backend)
        await driver.apply_studio_document({"inbounds": [
            {"tag": "wg1", "protocol": "wireguard", "port": 51820,
             "address": "10.66.66.0/24"},
            {"tag": "awg1", "protocol": "amneziawg", "port": 51821,
             "address": "10.77.77.0/24",
             "jc": 5, "jmin": 10, "jmax": 90, "s1": 20, "s2": 30,
             "h1": 111111, "h2": 222222, "h3": 333333, "h4": 444444},
        ]})
        await driver.start()
        wg_account = _account("bob", protocol="wireguard")
        await driver.create_account(wg_account)
        assert wg_account.settings["address"] == "10.66.66.2/32"
        awg_account = _account("alice", protocol="amneziawg")
        await driver.create_account(awg_account)
        assert awg_account.settings["inbound_addresses"]["awg1"] == "10.77.77.2/32"
        # and the AWG client profile renders against the AWG inbound only
        profile = driver.render_client_profile(awg_account)
        assert "Endpoint = 127.0.0.1:51821" in profile
        assert "Jc = 5" in profile

    asyncio.run(run())


def test_awg_usage_deltas_counted_exactly_once() -> None:
    async def run() -> None:
        driver, backend = _driver()
        await driver.start()
        account = _account()
        await driver.create_account(account)
        pub = account.settings["public_key"]
        template = (
            "mzawg0\tServerPriv\t{srv}\t51821\toff\n"
            "mzawg0\t{pub}\t(none)\t198.51.100.7:60123\t10.77.77.2/32\t{hs}\t{rx}\t{tx}\t0\n"
        )
        backend.dump_text = template.format(
            srv=KEY_SERVER, pub=pub, hs=NOW - 5, rx=1_000_000, tx=2_000_000)
        first = await driver.get_usage()
        assert len(first) == 1
        assert (first[0].uplink_bytes, first[0].downlink_bytes) == (1_000_000, 2_000_000)
        # unchanged counters bill nothing more
        second = await driver.get_usage()
        assert (second[0].uplink_bytes, second[0].downlink_bytes) == (0, 0)
        # growth bills only the delta
        backend.dump_text = template.format(
            srv=KEY_SERVER, pub=pub, hs=NOW - 5, rx=1_500_000, tx=2_000_000)
        third = await driver.get_usage()
        assert (third[0].uplink_bytes, third[0].downlink_bytes) == (500_000, 0)

    asyncio.run(run())


# ---------------------------------------------------------------------- #
# studio + catalog                                                         #
# ---------------------------------------------------------------------- #

def test_studio_apply_amneziawg_inbound_round_trip() -> None:
    async def run() -> None:
        backend = FakeAwgBackend()
        backend.running = False
        settings: dict[str, Any] = {
            "work_dir": tempfile.mkdtemp(prefix="mzawg-test-"),
            "advertise_host": "127.0.0.1",
            "allow_loopback_advertise": True,
        }
        driver = WireGuardDriver(settings, backend=backend)
        doc = {"inbounds": [{
            "tag": "awg1", "protocol": "amneziawg", "port": 51821,
            "address": "10.77.77.0/24", "endpoint": "vpn.example.com",
            "jc": 5, "jmin": 10, "jmax": 90, "s1": 20, "s2": 30,
            "h1": 111111, "h2": 222222, "h3": 333333, "h4": 444444,
        }]}
        await driver.apply_studio_document(doc)
        exported = driver.export_config_document()["inbounds"][0]
        assert exported["protocol"] == "amneziawg"
        assert exported["jc"] == 5 and exported["h4"] == 444444
        await driver.start()
        for line in AWG_LINES:
            assert line in backend.up_calls[0]

    asyncio.run(run())


def test_studio_rejects_invalid_awg_params() -> None:
    async def run() -> None:
        backend = FakeAwgBackend()
        settings: dict[str, Any] = {
            "work_dir": tempfile.mkdtemp(prefix="mzawg-test-"),
        }
        driver = WireGuardDriver(settings, backend=backend)
        doc = {"inbounds": [{
            "tag": "awg1", "protocol": "amneziawg", "port": 51821,
            "address": "10.77.77.0/24", "jmin": 90, "jmax": 90,
        }]}
        with pytest.raises(CoreError):
            await driver.apply_studio_document(doc)

    asyncio.run(run())


def test_catalog_and_wizard_list_amneziawg_member() -> None:
    assert "amneziawg" in WireGuardDriver.metadata.protocols
    assert "wireguard" in WireGuardDriver.metadata.protocols
    from app.studio.wizard import blueprint_for

    protocols = {p["id"]: p for p in blueprint_for("wireguard")["protocols"]}
    assert "amneziawg" in protocols and "wireguard" in protocols
    assert protocols["amneziawg"]["default_port"] == 51821
    keys = {f["key"] for t in protocols["amneziawg"]["transports"]
            for s in t["securities"] for f in s["fields"]}
    assert {"jc", "jmin", "jmax", "s1", "s2",
            "h1", "h2", "h3", "h4"} <= keys


def test_parse_awg_dump_real_shape() -> None:
    # Captured from a live `awg show all dump` (amneziawg-tools
    # 1.0.20210914): the interface row carries the listen port followed
    # by Jc/Jmin/Jmax/S1/S2/S3/S4/H1-H4 and further fields (27 columns),
    # NOT the 5-column wg shape. It must register the listen port and
    # must not be misparsed as a peer row.
    text = (
        "mzawg0\tServerPrivKey=\tServerPubKey=\t51821\t4\t8\t80\t15\t15"
        "\t0\t0\t528051242\t1365124384\t1741554286\t1828509576"
        "\t(null)\t(null)\t(null)\t(null)\t(null)\t(none)"
        "\t0\t0\t0\t0\t0\t0\toff\toff\toff\n"
        "mzawg0\tPeerPubKey=\t(none)\t198.51.100.7:60123\t10.77.77.2/32"
        "\t1700000000\t111\t222\t25\n"
    )
    dump = parse_wg_dump(text)
    assert dump.listen_ports == {"mzawg0": 51821}
    assert len(dump.peers) == 1
    assert dump.peers[0].public_key == "PeerPubKey="
    assert (dump.peers[0].transfer_rx, dump.peers[0].transfer_tx) == (111, 222)
