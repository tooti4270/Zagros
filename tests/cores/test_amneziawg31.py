"""AmneziaWG 3.1 + the operator's version picker (1.0 / 3.1 at core install).

Covered:
  * 1.0 rendering is byte-identical to the historic nine lines;
  * 3.1 rendering adds S3/S4, I1-I5, HeaderProtectionKey (only when
    every S >= 12), ContentPaddingAddition, RandomTrailers;
  * switching generations preserves keys/H1-H4/S1/S2 and is exactly
    reversible (dormant values stored, never rewritten);
  * validation: S3/S4 ranges, CPS tag strings (INI-injection proof),
    header protection key shape, padding range;
  * quality presets (gaming/stealth) apply on create / preset change,
    never override hand-tuned advanced values on edit;
  * driver update() switch with injected backend + studio/export/
    node-sync round-trips carrying the version + 3.1 params;
  * backend tooling resolution: 3.1 only from its side-by-side dir,
    fail-closed install when absent;
  * releases picker list for the wireguard core;
  * manifest/Dockerfile pins for the self-built 3.1 tooling.

Run: pytest tests/cores/test_amneziawg31.py -v
"""
from __future__ import annotations

import asyncio
import json
import sys
import types as _types
from pathlib import Path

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
    strip_config,
)
from app.cores.drivers.wireguard.backend import LocalAmneziaWgBackend  # noqa: E402
from app.cores.drivers.wireguard.wgtool import (  # noqa: E402
    normalize_awg_version,
    render_client,
    render_interface,
    DesiredPeer,
)
from app.cores.types import UserAccount  # noqa: E402

LITE = {  # the operator's awg-lite shape: S1/S2 below the HPK minimum
    "awg_jc": 1, "awg_jmin": 1, "awg_jmax": 10,
    "awg_s1": 1, "awg_s2": 1,
    "awg_h1": 123456789, "awg_h2": 234567891,
    "awg_h3": 345678912, "awg_h4": 456789123,
}
LITE_10_LINES = [
    "Jc = 1", "Jmin = 1", "Jmax = 10", "S1 = 1", "S2 = 1",
    "H1 = 123456789", "H2 = 234567891", "H3 = 345678912",
    "H4 = 456789123",
]


def test_version_normalization_fail_closed():
    assert normalize_awg_version(None) == "1.0"
    assert normalize_awg_version("awg-3.1") == "3.1"
    assert normalize_awg_version("v1.0") == "1.0"
    with pytest.raises(CoreError):
        normalize_awg_version("2.0")


def test_10_rendering_byte_identical():
    params = AwgParams.from_mapping(LITE, "1.0")
    assert params.ini_lines() == LITE_10_LINES


def test_31_rendering_lite_keeps_s_and_skips_hpk():
    params = AwgParams.from_mapping(LITE, "3.1")
    lines = params.ini_lines()
    assert "S1 = 1" in lines and "S2 = 1" in lines  # never rewritten
    assert "S3 = 15" in lines and "S4 = 15" in lines
    assert "I1 = <r 64>" in lines
    # S1/S2 < 12 -> header protection cannot run; not rendered
    assert not any(l.startswith("HeaderProtectionKey") for l in lines)
    assert params.header_protection_active is False
    # ...but the key is minted + stored for when S is raised
    assert len(params.header_protection_key) == 44


def test_31_rendering_default_has_hpk():
    params = AwgParams.from_mapping({}, "3.1")
    lines = params.ini_lines()
    assert params.header_protection_active is True
    assert f"HeaderProtectionKey = {params.header_protection_key}" in lines
    assert "S3 = 15" in lines and "S4 = 15" in lines


def test_switch_is_exactly_reversible():
    p10 = AwgParams.from_mapping(LITE, "1.0")
    stored = p10.to_mapping()
    p31 = AwgParams.from_mapping(stored, "3.1")
    back = AwgParams.from_mapping(p31.to_mapping(), "1.0")
    assert back.ini_lines() == LITE_10_LINES
    # dormant 3.1 material identical across the round trip
    assert back.header_protection_key == p31.header_protection_key
    assert back.s3 == p31.s3 and back.i1 == p31.i1


def test_31_optional_knobs_render_only_when_set():
    params = AwgParams.from_mapping({
        "awg_i2": "<b 0xc000000001><r 32><t>",
        "awg_content_padding_addition": "8-32",
        "awg_random_trailers": True,
        "awg_disable_cookies": True,
    }, "3.1")
    lines = params.ini_lines()
    assert "I2 = <b 0xc000000001><r 32><t>" in lines
    assert "ContentPaddingAddition = 8-32" in lines
    assert "RandomTrailers = on" in lines
    assert "DisableCookies = on" in lines
    # and none of them leak into a 1.0 config
    lines10 = AwgParams.from_mapping(params.to_mapping(), "1.0").ini_lines()
    assert not any(k in "\n".join(lines10) for k in
                   ("I2", "ContentPadding", "RandomTrailers", "S3"))


@pytest.mark.parametrize("bad", [
    {"awg_s3": 1217},
    {"awg_s4": 33},
    {"awg_i1": "<r 64>\nPostUp = rm -rf /"},   # INI injection
    {"awg_i1": "hello"},
    {"awg_i1": "<r 2000>"},                    # oversized signature
    {"awg_header_protection_key": "not-a-key"},
    {"awg_content_padding_addition": "32-8"},
    {"awg_content_padding_addition": "0-100"},
    {"awg_content_padding_addition": "abc"},
])
def test_31_validation(bad):
    with pytest.raises(CoreError):
        AwgParams.from_mapping(bad, "3.1")


def test_strip_config_keeps_31_keys():
    params = AwgParams.from_mapping(
        {"awg_random_trailers": True}, "3.1")
    text = render_interface(
        private_key="A" * 43 + "=", address="10.0.0.1/24",
        listen_port=51821, peers=[], awg=params)
    stripped = strip_config(text)
    for key in ("S3", "S4", "I1", "HeaderProtectionKey", "RandomTrailers"):
        assert key in stripped


def test_client_render_versioned():
    params31 = AwgParams.from_mapping({}, "3.1")
    text = render_client(
        private_key="A" * 43 + "=", address="10.0.0.2/32",
        server_public_key="B" * 43 + "=", endpoint_host="example.com",
        endpoint_port=51821, awg=params31)
    assert "HeaderProtectionKey" in text and "S3 = 15" in text
    params10 = AwgParams.from_mapping(params31.to_mapping(), "1.0")
    text10 = render_client(
        private_key="A" * 43 + "=", address="10.0.0.2/32",
        server_public_key="B" * 43 + "=", endpoint_host="example.com",
        endpoint_port=51821, awg=params10)
    assert "HeaderProtectionKey" not in text10 and "S3" not in text10


# --------------------------------------------------------------------- #
# driver level (injected fake backend, same shape as the AWG tests)
# --------------------------------------------------------------------- #
class FakeBackend:
    def __init__(self, settings=None, family=None):
        self.settings = settings or {"interface": "mzawg0"}
        self.interface = self.settings.get("interface", "mzawg0")
        self.running = True
        self.up_calls: list[str] = []
        self.synced: list[str] = []
        self._n = 0
        self.family = family if family is not None else []
        self.family.append(self)

    def for_listener(self, settings):
        child = FakeBackend(settings, family=self.family)
        child.running = self.running
        return child

    def is_installed(self):
        return True

    def install_packages(self):
        return "ok"

    def ensure_server_keys(self):
        return ("S" * 43 + "=", "P" * 43 + "=")

    def generate_keypair(self):
        self._n += 1
        return (f"{self._n:043d}=", f"{self._n + 100:043d}=")

    def generate_preshared(self):
        return "K" * 43 + "="

    def public_from_private(self, private):
        return "P" * 43 + "="

    def write_server_private_key(self, private):
        pass

    def read_server_private_key(self):
        return "S" * 43 + "="

    def up(self, config_text):
        self.up_calls.append(config_text)
        self.running = True

    def sync(self, config_text):
        self.synced.append(config_text)

    def down(self):
        self.running = False

    def is_running(self):
        return self.running

    def wait_ready(self, expected_port, timeout=5.0):
        pass

    def dump(self):
        from app.cores.drivers.wireguard.wgtool import WireGuardDump
        return WireGuardDump(interfaces=(), peers=(), listen_ports={})

    def version(self):
        return "v1.0.20210914"

    def logs(self, tail=200):
        return []

    def metrics(self):
        from app.cores.types import CoreMetrics
        return CoreMetrics()


def _driver(version="1.0"):
    backend = FakeBackend()
    driver = WireGuardDriver(
        {"awg_version": version, "protocol": "amneziawg",
         "advertise_host": "vpn.example.com", **LITE},
        backend=backend)
    return driver, backend


def test_driver_default_version_is_10():
    driver, _ = _driver()
    assert driver.awg_version() == "1.0"
    assert driver.settings["awg_version"] == "1.0"


def test_driver_update_switch_and_back():
    driver, _ = _driver()
    asyncio.run(driver.start())
    assert asyncio.run(driver.update("3.1")) == "awg-3.1"
    assert driver.awg_version() == "3.1"
    listener = driver._listeners()[0]
    assert listener["awg_s1"] == 1  # lite values preserved
    assert listener["awg_s3"] == 15
    assert len(listener["awg_header_protection_key"]) == 44
    config = driver.render_server_config(listener)
    assert "S3 = 15" in config and "HeaderProtectionKey" not in config
    assert asyncio.run(driver.update("1.0")) == "awg-1.0"
    config10 = driver.render_server_config(driver._listeners()[0])
    for line in LITE_10_LINES:
        assert line in config10
    assert "S3" not in config10


def test_driver_client_config_versioned_and_delivery_note():
    driver, _ = _driver("3.1")
    asyncio.run(driver.start())
    account = UserAccount(user_id=1, account_id="u1", username="u1",
                          protocol="amneziawg", enabled=True, settings={})
    asyncio.run(driver.create_account(account))
    profile = driver.render_client_profile(account)
    assert "S3 = 15" in profile and "I1 = <r 64>" in profile
    delivery = asyncio.run(driver.describe_delivery(account))
    note = delivery.sections[0].artifacts[-1].note
    assert "3.1" in note
    fields = {f.key: f.value for f in
              delivery.sections[0].artifacts[1].fields}
    assert fields["awg_version"] == "3.1"


def test_studio_preset_create_and_edit():
    driver, _ = _driver("3.1")
    asyncio.run(driver.start())
    doc = {"inbounds": [{
        "tag": "awg-stealth", "protocol": "amneziawg", "port": 51831,
        "address": "10.90.0.0/24", "awg_preset": "stealth",
    }]}
    asyncio.run(driver.apply_studio_document(doc))
    listener = driver._listeners()[0]
    assert listener["awg_preset"] == "stealth"
    assert listener["awg_jc"] == 6 and listener["awg_s4"] == 16
    assert listener["awg_content_padding_addition"] == "8-32"
    assert listener["awg_random_trailers"] is True
    # edit with the same preset but hand-tuned jc: advanced wins
    doc2 = {"inbounds": [{
        "tag": "awg-stealth", "protocol": "amneziawg", "port": 51831,
        "address": "10.90.0.0/24", "awg_preset": "stealth", "jc": 2,
    }]}
    asyncio.run(driver.apply_studio_document(doc2))
    assert driver._listeners()[0]["awg_jc"] == 2
    # export round-trip: preset + 3.1 fields, HPK write-only blank
    exported = driver.export_config_document()["inbounds"][0]
    assert exported["awg_preset"] == "stealth"
    assert exported["s3"] == 32 and exported["i1"] == "<r 96>"
    assert exported["header_protection_key"] == ""
    # node sync pins version + full params incl. HPK
    synced = driver.node_sync_document(
        {"inbounds": [{"tag": "awg-stealth", "protocol": "amneziawg"}]})
    inbound = synced["inbounds"][0]
    assert inbound["awg_version"] == "3.1"
    assert len(inbound["header_protection_key"]) == 44
    assert inbound["s3"] == 32


def test_backend_31_tooling_resolution_fail_closed(tmp_path):
    backend = LocalAmneziaWgBackend({
        "interface": "mzawg0", "work_dir": str(tmp_path),
        "awg_version": "3.1"})
    assert backend.executable == "/opt/zagros/amneziawg/3.1/bin/awg"
    assert backend.quick == "/opt/zagros/amneziawg/3.1/bin/awg-quick"
    if not Path(backend.executable).exists():
        assert backend.is_installed() is False
        assert backend._image_route_present() is False
        with pytest.raises(CoreError, match="3.1 tooling is not present"):
            backend.install_packages()
    backend10 = LocalAmneziaWgBackend({
        "interface": "mzawg0", "work_dir": str(tmp_path)})
    assert backend10.awg_version == "1.0"
    assert backend10.executable == "awg"


def test_releases_picker_wireguard():
    from app.cores.releases import recent_releases
    payload = asyncio.run(recent_releases("wireguard"))
    tags = [r["tag"] for r in payload["releases"]]
    assert tags == ["awg-1.0", "awg-3.1"]


def test_manifest_and_dockerfile_pins_31():
    manifest = json.loads(
        (ROOT / "vendor/amneziawg/manifest.json").read_text())
    awg31 = manifest["awg31"]
    assert awg31["tools"]["version"] == "3.1.20260812"
    assert awg31["tools"]["source"].endswith("v3.1.20260812")
    assert len(awg31["tools"]["sha256"]) == 64
    assert awg31["userspace"]["version"] == "3.1.20261116"
    assert awg31["userspace"]["source"].endswith("v3.1.20261116")
    assert len(awg31["userspace"]["sha256"]) == 64
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "amneziawg31-tools-build" in dockerfile
    assert "amneziawg31-go-build" in dockerfile
    assert "/opt/zagros/amneziawg/3.1/bin" in dockerfile
    assert "/opt/zagros/amneziawg/1.0/bin" in dockerfile


def test_resume_with_empty_settings_keeps_peer():
    """Enablement sync resumes with a settings shell; the stored keys
    and inbound addresses must survive or the peer vanishes."""
    import asyncio

    driver, _ = _driver()
    asyncio.run(driver.start())
    tag = driver._listeners()[0]["tag"]
    account = UserAccount(
        user_id=7, username="u", account_id="u-amneziawg",
        protocol="amneziawg", enabled=True,
        settings={"inbound_tags": [tag],
                  "inbound_addresses": {tag: "10.91.0.2/32"}})
    asyncio.run(driver.create_account(account))
    keys_before = dict(driver._accounts["u-amneziawg"].settings)
    asyncio.run(driver.suspend_account("u-amneziawg"))
    shell = UserAccount(
        user_id=7, username="u", account_id="u-amneziawg",
        protocol="amneziawg", enabled=True, settings={})
    asyncio.run(driver.resume_account(shell))
    after = driver._accounts["u-amneziawg"]
    assert after.enabled
    assert after.settings["public_key"] == keys_before["public_key"]
    assert after.settings["inbound_addresses"] == keys_before["inbound_addresses"]
    peers = driver._desired_peers(driver._listeners()[0])
    assert [p.public_key for p in peers] == [keys_before["public_key"]]
