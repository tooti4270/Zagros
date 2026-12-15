"""IPsec family (strongSwan) driver: rendering, provisioning, stats, GRE honesty."""
from __future__ import annotations

import pytest

from app.cores.drivers.strongswan.backend import gre_interface_name
from app.cores.drivers.strongswan.capabilities import provider_capability
from app.cores.drivers.strongswan.driver import StrongSwanDriver
from app.cores.drivers.strongswan.stats import (
    IkeSession, parse_ip_link_counters, parse_swanctl_raw,
)
from app.cores.exceptions import CoreError
from app.cores.types import CoreMetrics, UserAccount


class Backend:
    def __init__(self):
        self.running = False
        self.configured = None
        self.material = None
        self.loaded = 0
        self.killed = []
        self.sessions = []
        self.gre = {}          # tag -> (rx, tx)
        self.gre_up = set()
        self.ensured = []
        self.removed = []
        self.gre_events = []   # ordered ("ensure"|"remove", tag) calls
        self.pki = {"ca_crt": "CA-PEM", "server_crt": "SRV-PEM", "server_key": "KEY-PEM",
                    "ca_key": "CAKEY-PEM"}

    def install_packages(self): return "installed"
    def verify_installation(self): return None
    def ensure_pki(self, server_id): return {"ca_crt": "CA-PEM", "server_crt": "SRV-PEM"}
    def read_pki(self): return dict(self.pki)
    def store_pki(self, material):
        self.pki.update(material)
        return sorted(material)
    def configure(self, conf, material): self.configured, self.material = conf, material
    def load_config(self): self.loaded += 1
    def start(self): self.running = True
    def stop(self): self.running = False
    def purge(self): self.running = False
    def is_running(self): return self.running
    def version(self): return "5.9.14"
    def metrics(self): return CoreMetrics()
    def logs(self, tail=200): return []
    def list_sessions(self): return list(self.sessions)
    def terminate_account(self, account_id): self.killed.append(account_id)
    def ensure_gre_tunnel(self, spec):
        self.ensured.append(spec["tag"]); self.gre_up.add(spec["tag"])
        self.gre_events.append(("ensure", spec["tag"]))
    def remove_gre_tunnel(self, tag):
        self.removed.append(tag); self.gre_up.discard(tag)
        self.gre_events.append(("remove", tag))
    def gre_counters(self, tag): return self.gre.get(tag)
    def gre_is_up(self, tag): return tag in self.gre_up


def make_driver(**overrides):
    backend = Backend()
    settings = {"work_dir": "/tmp/zg-ss-test", "advertise_host": "vpn.example.test",
                "inbounds": [], **overrides}
    return StrongSwanDriver(settings, backend=backend), backend


def ikev2_inbound(**overrides):
    return {"tag": "ikev2-main", "protocol": "ikev2", "listen": "0.0.0.0", "port": 500,
            "nat_port": 4500, "subnet": "10.78.0.0/24", "dns": ["1.1.1.1"],
            "authentication": "EAP-MSCHAPv2", **overrides}


def gre_inbound(**overrides):
    return {"tag": "gre-branch", "protocol": "gre", "local": "203.0.113.1",
            "remote": "198.51.100.7", "tunnel_local": "10.79.0.1/30",
            "tunnel_remote": "10.79.0.2/30", "mtu": 1400,
            "ipsec_protect": False, "ipsec_psk": "", **overrides}


def account(password="safe-password", protocol="ikev2"):
    return UserAccount(user_id=1, username="alice", account_id="1.alice",
                       protocol=protocol, settings={"password": password})


def test_family_card_declares_both_chips_and_gre_honesty():
    meta = StrongSwanDriver.metadata
    assert meta.id == "strongswan" and meta.name == "IPsec"
    assert meta.protocols == ["ikev2", "gre"]
    assert meta.provides == {"strongswan"}
    cap = provider_capability(installed=True)
    assert cap["family"] == "IPsec" and cap["chips"] == ["ikev2", "gre"]
    assert cap["ikev2"]["user_auth"] == "EAP-MSCHAPv2"
    assert cap["gre"]["per_user_accounts"] is False
    assert "per-inbound" in cap["gre"]["accounting"]


def test_gre_interface_name_is_kernel_legal_and_stable():
    name = gre_interface_name("gre-branch")
    assert len(name) <= 15 and name == gre_interface_name("gre-branch")
    assert name != gre_interface_name("gre-other")


@pytest.mark.parametrize("change,reason", [
    ({"port": 501}, "UDP/500"),
    ({"authentication": "PSK"}, "EAP-MSCHAPv2"),
    ({"subnet": "8.8.0.0/24"}, "private IPv4"),
    ({"subnet": "bad"}, "invalid IKEv2"),
])
def test_ikev2_negative_validation(change, reason):
    driver, _ = make_driver()
    errors = driver.validate_studio_document({"inbounds": [ikev2_inbound(**change)]})
    assert errors and reason in errors[0]


@pytest.mark.parametrize("change,reason", [
    ({"remote": "203.0.113.1"}, "must differ"),
    ({"remote": "not-an-ip"}, "IPv4 address"),
    ({"tunnel_remote": "10.79.0.1/30"}, "must differ"),
    ({"tunnel_local": "10.79.0.1/24"}, "prefixes must match"),
    ({"ipsec_protect": True, "ipsec_psk": "short"}, "at least 8"),
])
def test_gre_negative_validation(change, reason):
    driver, _ = make_driver()
    errors = driver.validate_studio_document({"inbounds": [gre_inbound(**change)]})
    assert errors and reason in errors[0]


def test_two_ikev2_listeners_rejected_but_mixed_family_ok():
    driver, _ = make_driver()
    errors = driver.validate_studio_document(
        {"inbounds": [ikev2_inbound(), ikev2_inbound(tag="ikev2-two")]})
    assert errors and "single IKEv2 listener" in errors[0]
    assert driver.validate_studio_document(
        {"inbounds": [ikev2_inbound(), gre_inbound()]}) == []


@pytest.mark.asyncio
async def test_swanctl_rendering_has_cert_server_eap_users_and_pool(tmp_path):
    driver, backend = make_driver(inbounds=[ikev2_inbound()])
    item = account()
    await driver.create_account(item)
    conf = backend.configured
    assert "auth = pubkey" in conf and "certs = server.crt" in conf
    assert "auth = eap-mschapv2" in conf and "eap_id = %any" in conf
    assert 'id = "1.alice"' in conf and 'secret = "safe-password"' in conf
    assert "addrs = 10.78.0.0/24" in conf
    # disabled users are not provisioned
    await driver.suspend_account(item.account_id)
    assert "1.alice" not in backend.configured
    assert item.account_id in backend.killed


@pytest.mark.asyncio
async def test_gre_protect_renders_transport_conn_and_psk_secret():
    driver, backend = make_driver(inbounds=[
        gre_inbound(ipsec_protect=True, ipsec_psk="a-strong-psk-value")])
    await driver.apply_studio_document({"inbounds": [
        gre_inbound(ipsec_protect=True, ipsec_psk="a-strong-psk-value")]})
    conf = backend.configured
    assert "mode = transport" in conf
    assert "local_ts = 203.0.113.1/32[gre]" in conf
    assert 'secret = "a-strong-psk-value"' in conf
    # unprotected GRE renders no charon connection at all (plain kernel GRE)
    driver2, backend2 = make_driver(inbounds=[gre_inbound()])
    await driver2.apply_studio_document({"inbounds": [gre_inbound()]})
    assert "connections {" in backend2.configured
    assert "gre-branch" not in backend2.configured.split("secrets")[0].split("pools")[0]


@pytest.mark.asyncio
async def test_gre_accounts_are_rejected_honestly():
    driver, _ = make_driver(inbounds=[gre_inbound()])
    with pytest.raises(CoreError, match="site-to-site"):
        await driver.create_account(account(protocol="gre"))
    with pytest.raises(CoreError, match="site-to-site"):
        await driver.build_client_config(account(protocol="gre"))


@pytest.mark.asyncio
async def test_start_creates_gre_tunnels_and_stop_removes_them():
    driver, backend = make_driver(inbounds=[ikev2_inbound(), gre_inbound()])
    await driver.start()
    assert backend.ensured == ["gre-branch"]
    await driver.stop()
    assert backend.removed == ["gre-branch"]


_RAW = (
    "list-sa event {ikev2-ikev2-main {uniqueid=7 version=2 state=ESTABLISHED "
    "local-host=203.0.113.1 local-port=4500 local-id=vpn.example.test "
    "remote-host=192.0.2.55 remote-port=4500 remote-id=phone "
    "remote-eap-id=1.alice established=120 child-sas {net-1 {name=ikev2-ikev2-main "
    "uniqueid=9 reqid=1 state=INSTALLED mode=TUNNEL protocol=ESP bytes-in=1000 "
    "packets-in=10 bytes-out=2000 packets-out=20 "
    "local-ts=[0.0.0.0/0] remote-ts=[10.78.0.5/32]}}}}"
)


def test_parse_swanctl_raw_documented_format():
    sessions = parse_swanctl_raw(_RAW)
    assert len(sessions) == 1
    session = sessions[0]
    assert session.account_id == "1.alice"
    assert session.bytes_in == 1000 and session.bytes_out == 2000
    assert session.virtual_ip == "10.78.0.5"
    assert session.remote_host == "192.0.2.55"


def test_parse_ip_link_counters():
    text = '[{"ifname":"zggre12345678","stats64":{"rx":{"bytes":5000},"tx":{"bytes":7000}}}]'
    assert parse_ip_link_counters(text) == (5000, 7000)
    assert parse_ip_link_counters("not json") is None
    assert parse_ip_link_counters("[]") is None


@pytest.mark.asyncio
async def test_usage_deltas_counted_exactly_once_and_gre_is_per_inbound():
    driver, backend = make_driver(inbounds=[ikev2_inbound(), gre_inbound()])
    backend.running = True
    backend.sessions = [IkeSession(
        ike_name="ikev2-ikev2-main", ike_id="7", remote_id="phone",
        remote_eap_id="1.alice", remote_host="192.0.2.55",
        virtual_ip="10.78.0.5", state="ESTABLISHED",
        bytes_in=1000, bytes_out=2000)]
    backend.gre = {"gre-branch": (5000, 7000)}
    first = await driver.get_usage()
    by_id = {record.account_id: record for record in first}
    assert by_id["1.alice"].uplink_bytes == 1000
    assert by_id["1.alice"].downlink_bytes == 2000
    assert by_id["gre:gre-branch"].uplink_bytes == 5000
    assert by_id["gre:gre-branch"].downlink_bytes == 7000
    # identical second poll: no new bytes, no replay
    assert await driver.get_usage() == []
    # growth only emits the delta
    backend.sessions = [IkeSession(
        ike_name="ikev2-ikev2-main", ike_id="7", remote_id="phone",
        remote_eap_id="1.alice", state="ESTABLISHED",
        bytes_in=1300, bytes_out=2600)]
    backend.gre = {"gre-branch": (5500, 7000)}
    third = {r.account_id: r for r in await driver.get_usage()}
    assert third["1.alice"].uplink_bytes == 300
    assert third["gre:gre-branch"].uplink_bytes == 500
    # per-user filtered reads never include the GRE inbound record
    filtered = await driver.get_usage(["1.alice"])
    assert all(not r.account_id.startswith("gre:") for r in filtered)


@pytest.mark.asyncio
async def test_gre_filtered_read_emits_only_when_inbound_id_requested():
    # The recorder folds inbound-level records by explicitly requesting
    # the driver's declared inbound ids; a read naming only a user (or an
    # unrelated id) must not surface them.
    driver, backend = make_driver(inbounds=[gre_inbound()])
    backend.gre = {"gre-branch": (5000, 7000)}
    records = await driver.get_usage(["gre:gre-branch"])
    assert [(r.account_id, r.uplink_bytes, r.downlink_bytes) for r in records] == [
        ("gre:gre-branch", 5000, 7000)]
    assert driver.inbound_usage_account_ids() == ["gre:gre-branch"]
    backend.gre = {"gre-branch": (6000, 7000)}
    assert await driver.get_usage(["1.alice"]) == []
    # the unrequested poll above must not have consumed the delta
    records = await driver.get_usage(["gre:gre-branch"])
    assert [(r.uplink_bytes, r.downlink_bytes) for r in records] == [(1000, 0)]


@pytest.mark.asyncio
async def test_gre_baselines_snapshot_restore_is_restart_safe():
    driver, backend = make_driver(inbounds=[gre_inbound()])
    backend.gre = {"gre-branch": (5000, 7000)}
    await driver.get_usage()
    snapshot = driver.usage_tracker_snapshot(["gre:gre-branch"])
    assert snapshot == {"gre:gre-branch": (5000, 7000)}

    # panel restart: fresh driver (empty tracker), same kernel counters;
    # the persisted baseline makes the first poll a no-op, and only real
    # growth after the restart is emitted.
    driver2, backend2 = make_driver(inbounds=[gre_inbound()])
    backend2.gre = {"gre-branch": (5000, 7000)}
    driver2.restore_usage_baselines(snapshot)
    assert await driver2.get_usage() == []
    backend2.gre = {"gre-branch": (5500, 7600)}
    records = await driver2.get_usage()
    assert [(r.uplink_bytes, r.downlink_bytes) for r in records] == [(500, 600)]


@pytest.mark.asyncio
async def test_gre_endpoint_change_recreates_kernel_interface():
    driver, backend = make_driver(inbounds=[gre_inbound()])
    backend.running = True
    await driver.apply_studio_document(
        {"inbounds": [gre_inbound(remote="198.51.100.99")]})
    # delete BEFORE create, with the new endpoint in the recreated spec
    assert backend.gre_events == [("remove", "gre-branch"),
                                  ("ensure", "gre-branch")]
    assert backend.removed == ["gre-branch"]


@pytest.mark.asyncio
async def test_gre_local_change_also_recreates_kernel_interface():
    driver, backend = make_driver(inbounds=[gre_inbound()])
    backend.running = True
    await driver.apply_studio_document(
        {"inbounds": [gre_inbound(local="203.0.113.2")]})
    assert backend.gre_events == [("remove", "gre-branch"),
                                  ("ensure", "gre-branch")]


@pytest.mark.asyncio
async def test_gre_unchanged_endpoints_do_not_recreate_interface():
    driver, backend = make_driver(inbounds=[gre_inbound()])
    backend.running = True
    # an edit that leaves local/remote alone (mtu only) must NOT tear
    # the tunnel down — ensure stays the idempotent no-op path
    await driver.apply_studio_document({"inbounds": [gre_inbound(mtu=1380)]})
    assert backend.removed == []
    assert backend.gre_events == [("ensure", "gre-branch")]


@pytest.mark.asyncio
async def test_delivery_carries_ca_file_and_credentials():
    driver, _ = make_driver(inbounds=[ikev2_inbound()])
    item = account()
    await driver.create_account(item)
    cfg = await driver.build_client_config(item)
    assert cfg.protocol == "ikev2" and cfg.payload["authentication"] == "EAP-MSCHAPv2"
    assert cfg.payload["ca_cert"] == "CA-PEM"
    assert "safe-password" not in repr(cfg)
    profile = await driver.describe_delivery(item)
    kinds = [artifact.kind.value for section in profile.sections for artifact in section.artifacts]
    assert "file" in kinds and "fields" in kinds


@pytest.mark.asyncio
async def test_swanctl_secret_section_name_has_no_dots(tmp_path):
    # Regression (live-found): platform account ids contain dots
    # ("1.alice"); rendered verbatim as the secrets section name, the
    # dot is a swanctl.conf syntax error and charon loads NOTHING from
    # the file. The section name must be sanitised while the quoted
    # id value keeps the exact account id.
    driver, backend = make_driver(inbounds=[ikev2_inbound()])
    item = account()
    await driver.create_account(item)
    conf = backend.configured
    assert "eap-1_alice {" in conf
    assert "eap-1.alice" not in conf
    assert 'id = "1.alice"' in conf
