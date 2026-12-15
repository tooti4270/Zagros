"""App-envelope delivery completeness pins (13 Dec audit follow-up):
Snell real client version, xhttp transport params end-to-end
(compose -> share link -> host re-emission), hy2 mport only when
configured, MASQUE/XDrive params, IKEv2/MASQUE/SoftEther in the
app-delivery protocol set."""
import json
import urllib.parse

from app.cores.delivery import (
    ArtifactKind,
    DeliveryArtifact,
    DeliveryField,
    DeliveryProfile,
    DeliverySection,
    share_url_for_outbound,
)
from app.portal.hostengine import HostEntry, HostSettingsEngine, _emit
from app.portal.service import PortalService
from app.utils.shareurl import parse_share_url


def _qs(link):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlparse(link).query))


def test_snell_link_carries_real_client_version():
    link = share_url_for_outbound(
        {"type": "snell", "server": "203.0.113.10", "server_port": 8449,
         "version": 4, "psk": "psk", "userkey": "uk"}, "Snell")
    assert _qs(link)["version"] == "4"
    assert _qs(link)["userkey"] == "uk"
    # no version on the fragment -> v4 wire, never the rejected v5
    link = share_url_for_outbound(
        {"type": "snell", "server": "h", "server_port": 1, "psk": "p"}, "S")
    assert _qs(link)["version"] == "4"
    # host re-emission preserves it
    assert _qs(_emit(parse_share_url(link), "S"))["version"] == "4"


def test_xhttp_link_carries_path_host_mode_extra():
    link = share_url_for_outbound(
        {"type": "vless", "server": "203.0.113.10", "server_port": 443,
         "uuid": "u", "tls": {"enabled": True, "server_name": "sni"},
         "transport": {"type": "xhttp", "path": "/xh", "host": "cdn",
                       "mode": "stream-one",
                       "extra": {"xmux": {"maxConcurrency": 4}}}},
        "XHTTP")
    q = _qs(link)
    assert q["type"] == "xhttp" and q["path"] == "/xh"
    assert q["host"] == "cdn" and q["mode"] == "stream-one"
    assert json.loads(q["extra"])["xmux"]["maxConcurrency"] == 4
    # host-engine re-emission must not drop mode/extra/path/host
    q2 = _qs(_emit(parse_share_url(link), "XHTTP"))
    assert q2["path"] == "/xh" and q2["host"] == "cdn"
    assert q2["mode"] == "stream-one" and "xmux" in q2["extra"]


def test_hy2_mport_only_when_configured():
    base = {"type": "hysteria2", "server": "h", "server_port": 8443,
            "password": "p", "tls": {"server_name": "sni"}}
    assert "mport" not in _qs(share_url_for_outbound(base, "H"))
    hopping = share_url_for_outbound(
        {**base, "mport": "20000-30000"}, "H")
    assert _qs(hopping)["mport"] == "20000-30000"
    ranged = share_url_for_outbound(
        {**base, "server_ports": ["8443", "9000-9010"]}, "H")
    assert _qs(ranged)["mport"] == "8443,9000-9010"


def test_xdrive_link_carries_complete_settings():
    settings = {"service": "s3", "remoteFolder": "prefix",
                "secrets": ["ak", "sk"],
                "s3": {"endpoint": "https://s3.example.com",
                       "bucket": "bkt", "region": "eu-1"}}
    link = share_url_for_outbound(
        {"type": "vless", "server": "h", "server_port": 443, "uuid": "u",
         "encryption": "enc", "tls": {"enabled": False},
         "transport": {"type": "xdrive", "xdrive": settings}}, "XD")
    q = _qs(link)
    assert q["type"] == "xdrive" and q["service"] == "s3"
    assert json.loads(q["extra"])["s3"]["bucket"] == "bkt"
    assert json.loads(q["xdrive"])["secrets"] == ["ak", "sk"]


def test_app_delivery_protocols_cover_fields_file_cores():
    assert {"ikev2", "masque", "softether", "l2tp", "sstp",
            "wireguard", "amneziawg", "openconnect", "openvpn"} <= \
        PortalService.APP_DELIVERY_PROTOCOLS


def _expanded(artifacts, *, protocol="ikev2", tag="in-a"):
    profile = DeliveryProfile(core_id="strongswan", sections=[
        DeliverySection(protocol=protocol, title="T", engine="x",
                        inbound_tag=tag, artifacts=artifacts)])
    out = HostSettingsEngine().expand(
        profile, {tag: [HostEntry(address="{SERVER_IP}")]},
        {"USERNAME": "alice", "SERVER_IP": "203.0.113.10"})
    return out.sections[0].artifacts


def test_host_expansion_keeps_ca_and_json_files_verbatim_once():
    ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    artifacts = _expanded([
        DeliveryArtifact(kind=ArtifactKind.FILE, label="CA",
                         content=ca, filename="ca.crt",
                         mime="application/x-pem-file"),
        DeliveryArtifact(kind=ArtifactKind.FILE, label="JSON",
                         content='{"outbounds": []}',
                         filename="masque.json",
                         mime="application/json"),
    ])
    assert [(a.filename, a.content) for a in artifacts] == [
        ("ca.crt", ca), ("masque.json", '{"outbounds": []}')]


def test_host_expansion_preserves_fields_server_port():
    artifacts = _expanded([
        DeliveryArtifact(kind=ArtifactKind.FIELDS, label="OC", fields=[
            DeliveryField(key="server", label="Server",
                          value="old.example.com:4443"),
            DeliveryField(key="username", label="Username", value="alice"),
        ])], protocol="openconnect")
    fields = {f.key: f.value for f in artifacts[0].fields}
    assert fields == {"server": "203.0.113.10:4443",
                      "username": "alice"}
