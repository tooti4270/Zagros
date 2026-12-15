"""MASQUE CONNECT-IP protocol wiring on the Xray driver.

Pins the panel-side registration: driver protocol + account settings,
the legacy account model (``ProxyTypes.Masque`` → ``MasqueAccount``
TypedMessage matching Xray >= v26.9.30), credential derivation, the
studio bridge translation (TLS + ALPN wire mode + address pool),
listener claims, and delivery as Xray JSON + manual-entry fields only
(no share link exists for MASQUE — none is invented).
"""
from __future__ import annotations

import asyncio
import sys
import types as _types
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg
sys.path.insert(0, str(ROOT))

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.xray import XrayDriver  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.test_xray_driver import FakeBackend  # noqa: E402

MASQUE_INBOUNDS: dict[str, dict[str, Any]] = {
    "MASQUE_BOTH": {
        "protocol": "masque", "network": "masque", "tls": "tls",
        "header_type": "", "port": 8445, "masque_mode": "both",
        "path": "/.well-known/masque/ip/*/*/",
        "sni": ["masque.example.com"],
    },
    "MASQUE_H2": {
        "protocol": "masque", "network": "masque", "tls": "tls",
        "header_type": "", "port": 8446, "masque_mode": "h2",
        "path": "/.well-known/masque/ip/*/*/",
        "sni": ["masque.example.com"],
    },
    "VLESS_IN": {
        "protocol": "vless", "network": "tcp", "tls": "tls",
        "header_type": "", "port": 443, "sni": ["www.example.com"],
    },
}

MASQUE_HOSTS: dict[str, list[dict[str, Any]]] = {
    "MASQUE_BOTH": [{
        "remark": "MASQUE · DE", "address": ["de.example.com"], "port": 8445,
        "sni": ["masque.example.com"], "host": [], "path": None,
        "alpn": "", "fingerprint": "", "tls": None,
    }],
    "MASQUE_H2": [{
        "remark": "MASQUE H2", "address": ["de.example.com"], "port": 8446,
        "sni": ["masque.example.com"], "host": [], "path": None,
        "alpn": "", "fingerprint": "", "tls": None,
    }],
}


def _driver(settings=None):
    backend = FakeBackend(inbounds=MASQUE_INBOUNDS, hosts=MASQUE_HOSTS)
    return XrayDriver(settings or {}, backend=backend), backend


def _account(**settings) -> UserAccount:
    return UserAccount(user_id=1, username="alice",
                       account_id="1.alice.masque",
                       protocol="masque", settings=settings)


def test_masque_registered_on_the_xray_family_card():
    assert "masque" in XrayDriver.metadata.protocols


def test_account_model_and_settings_model():
    from app.models.proxy import MasqueSettings, ProxyTypes
    from xray_api.types.account import MasqueAccount

    assert ProxyTypes("masque") is ProxyTypes.Masque
    assert ProxyTypes.Masque.account_model is MasqueAccount
    assert ProxyTypes.Masque.settings_model is MasqueSettings
    assert MasqueSettings.model_validate({"password": "pw"}).password == "pw"
    assert MasqueSettings.model_validate({}).password  # minted by default


def test_masque_account_typed_message_matches_core():
    from xray_api.types.account import MasqueAccount

    account = MasqueAccount(email="1.alice", password="s3cret")
    message = account.message
    assert message.type == "xray.proxy.masque.Account"
    from xray_api.proto.proxy.masque.config_pb2 import Account

    parsed = Account()
    parsed.ParseFromString(message.value)
    assert parsed.password == "s3cret"


def test_credential_key_derivation_covers_masque():
    from app.platform.credentials import derive, materialize_settings

    key = "00" * 16
    assert derive(key, "alice", "masque")["password"]
    settings = materialize_settings(key, "alice", "masque")
    assert settings["password"] == derive(key, "alice", "masque")["password"]


def test_legacy_backend_maps_masque_account_model():
    from app.cores.drivers.xray.backend import LegacyXrayBackend

    assert LegacyXrayBackend._ACCOUNT_MODELS["masque"] == "MasqueAccount"


def test_create_account_uses_bare_email_as_basic_username():
    driver, backend = _driver()
    account = _account()
    asyncio.run(driver.create_account(account))
    assert {tag for tag, *_ in backend.added} == {"MASQUE_BOTH", "MASQUE_H2"}
    for _tag, protocol, email, settings in backend.added:
        assert protocol == "masque"
        # email IS the Basic username: no ".masque" suffix, and the
        # username helper key must not leak into the core account.
        assert email == "1.alice"
        assert settings["password"]
        assert "username" not in settings


def test_suspend_removes_bare_email_and_resume_readds():
    driver, backend = _driver()
    asyncio.run(driver.create_account(_account(password="pw")))
    asyncio.run(driver.suspend_account("1.alice.masque"))
    removed = {(tag, email) for tag, email in backend.removed}
    assert ("MASQUE_BOTH", "1.alice") in removed
    assert ("MASQUE_H2", "1.alice") in removed
    asyncio.run(driver.resume_account(_account(password="pw")))
    assert backend.added[-1][2] == "1.alice"


def test_listener_claims_follow_the_wire():
    driver, _backend = _driver()
    claims = asyncio.run(driver.listener_claims())
    masque = {(c.label, c.transport) for c in claims if c.protocol == "masque"}
    assert masque == {
        ("MASQUE_BOTH", "tcp"), ("MASQUE_BOTH", "udp"),
        ("MASQUE_H2", "tcp"),
    }


def test_describe_delivery_fields_json_and_note_no_link():
    from app.cores.delivery import ArtifactKind

    driver, _backend = _driver()
    profile = asyncio.run(driver.describe_delivery(_account(password="pw")))
    section = profile.sections[0]
    kinds = [a.kind for a in section.artifacts]
    assert ArtifactKind.LINK not in kinds  # no invented share link
    assert kinds.count(ArtifactKind.FIELDS) == 2
    assert kinds.count(ArtifactKind.FILE) == 2
    assert kinds.count(ArtifactKind.NOTE) == 1
    fields = {f.key: f.value for f in section.artifacts[0].fields}
    assert fields["protocol"] == "MASQUE"
    assert fields["username"] == "1.alice"
    assert fields["password"] == "pw"
    assert fields["alpn"] == "h3,h2"
    assert "v2rayNG" in (section.artifacts[0].note or "")
    import json

    config = json.loads(section.artifacts[1].content)
    outbound = config["outbounds"][0]
    assert outbound["protocol"] == "masque"
    assert outbound["streamSettings"]["network"] == "masque"
    assert outbound["streamSettings"]["masqueSettings"]["user"] == "1.alice"
    assert outbound["streamSettings"]["masqueSettings"]["pass"] == "pw"
    assert outbound["streamSettings"]["tlsSettings"]["alpn"] == ["h3", "h2"]


def test_client_config_items_are_xray_json_not_singbox():
    driver, _backend = _driver()
    items = asyncio.run(driver.client_config_items(_account(password="pw")))
    assert len(items) == 2
    assert all(i.engine == "xray" for i in items)
    assert items[0].payload["format"] == "xray-json"
    assert items[0].payload["username"] == "1.alice"
    assert items[0].payload["outbounds"][0]["protocol"] == "masque"


def _studio_entry(**over):
    entry = {
        "tag": "masque-main", "protocol": "masque", "port": 8445,
        "transport": "masque", "security": "tls",
        "sni": "masque.example.com",
    }
    entry.update(over)
    return entry


def test_studio_bridge_renders_masque_inbound(tmp_path):
    driver, _backend = _driver({"cert_dir": str(tmp_path)})
    native = driver._studio_entry_to_native(_studio_entry())
    assert native["protocol"] == "masque"
    assert native["settings"] == {"clients": [], "address": ["10.99.0.1/24"]}
    stream = native["streamSettings"]
    assert stream["network"] == "masque"
    assert stream["masqueSettings"] == {"path": "/.well-known/masque/ip/*/*/"}
    assert stream["tlsSettings"]["alpn"] == ["h3", "h2"]  # both wires
    assert native["sniffing"] == {"enabled": False}

    h2 = driver._studio_entry_to_native(_studio_entry(masque_mode="h2"))
    assert h2["streamSettings"]["tlsSettings"]["alpn"] == ["h2"]
    h3 = driver._studio_entry_to_native(_studio_entry(masque_mode="h3"))
    assert h3["streamSettings"]["tlsSettings"]["alpn"] == ["h3"]


def test_studio_bridge_masque_advanced_pool_and_mtu(tmp_path):
    driver, _backend = _driver({"cert_dir": str(tmp_path)})
    native = driver._studio_entry_to_native(_studio_entry(
        masque_address="10.88.0.1/24, fd00::1/64", masque_mtu=1400,
        path="/custom/*/*/"))
    assert native["settings"]["address"] == ["10.88.0.1/24", "fd00::1/64"]
    assert native["settings"]["mtu"] == 1400
    assert native["streamSettings"]["masqueSettings"]["path"] == "/custom/*/*/"


def test_studio_bridge_masque_rejects_bad_shapes(tmp_path):
    driver, _backend = _driver({"cert_dir": str(tmp_path)})
    for over in (
        {"transport": "tcp"},
        {"security": "none"},
        {"security": "reality"},
        {"masque_mode": "h1"},
        {"masque_address": "10.99.0.1/31"},
        {"masque_address": "10.99.0.1/24,10.98.0.1/24"},
        {"masque_address": "not-an-ip"},
        {"masque_mtu": 1200},
        {"path": "no-slash"},
    ):
        try:
            driver._studio_entry_to_native(_studio_entry(**over))
        except CoreError:
            continue
        raise AssertionError(f"accepted bad masque entry {over}")


def test_wizard_blueprint_offers_masque_quality_knobs_only():
    from app.studio.wizard import blueprint_for

    protocols = {p["id"]: p for p in blueprint_for("xray")["protocols"]}
    assert "masque" in protocols
    transport = protocols["masque"]["transports"][0]
    assert transport["id"] == "masque"
    fields = {f["key"]: f for f in transport["securities"][0]["fields"]}
    assert fields["masque_mode"]["options"] == ["both", "h3", "h2"]
    assert fields["masque_mode"].get("section") == "general"
    for advanced in ("path", "masque_address", "masque_mtu"):
        assert fields[advanced].get("section") == "advanced"
    assert "v2rayNG" in fields["masque_mode"]["help"]


def test_legacy_v2ray_json_config_masque_outbound():
    from app.subscription.v2ray import V2rayJsonConfig

    conf = V2rayJsonConfig()
    conf.add(
        remark="MASQUE",
        address="de.example.com",
        inbound={
            "protocol": "masque", "network": "masque", "port": 8445,
            "tls": "tls", "sni": ["masque.example.com"], "host": [],
            "path": "/.well-known/masque/ip/*/*/", "header_type": "",
            "masque_mode": "both", "fragment_setting": "",
            "noise_setting": "", "random_user_agent": False,
        },
        settings={"username": "1.alice", "password": "pw"},
    )
    import json

    rendered = conf.render()
    configs = json.loads(rendered) if isinstance(rendered, str) else rendered
    if isinstance(configs, dict):
        configs = [configs]
    outbound = configs[0]["outbounds"][0]
    assert outbound["protocol"] == "masque"
    assert outbound["settings"] == {"address": "de.example.com", "port": 8445}
    stream = outbound["streamSettings"]
    assert stream["network"] == "masque"
    assert stream["masqueSettings"]["user"] == "1.alice"
    assert stream["masqueSettings"]["pass"] == "pw"
    assert stream["tlsSettings"]["alpn"] == ["h3", "h2"]


def test_sync_accounts_isolates_unreconcilable_account():
    """One bad account must not leave later accounts deleted.

    Live regression: hydration sync deleted every account, then died
    on a legacy vmess row with no inbound, so the MASQUE account
    after it never returned to the core (401 for a valid user).
    """
    import uuid

    driver, backend = _driver()
    bad = UserAccount(user_id=12, username="ali-ovpn",
                      account_id="12.ali-ovpn.vmess", protocol="vmess",
                      settings={"id": str(uuid.uuid4())})
    good = _account(password="<redacted>")
    try:
        asyncio.run(driver.sync_accounts([bad, good]))
        raised = False
    except Exception:
        raised = True
    assert raised  # deferral still reported to the caller
    assert ("MASQUE_BOTH", "masque", "1.alice") in {(t, p, e) for t, p, e, _s in backend.added}
