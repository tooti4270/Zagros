"""NaiveProxy protocol wiring on the Xray driver (NAIVE track).

Pins the panel-side registration the blocker note listed: driver protocol
+ account settings keys, account provisioning through the existing
Handler-API-shaped backend calls, the legacy account model
(``ProxyTypes.Naive`` → ``NaiveAccount`` TypedMessage), the studio bridge
translation (TLS cert + masquerade), listener claims, and delivery as the
raw ``naive+https://`` / ``naive+quic://`` link only (sing-box has no
naive outbound — nothing is faked into its JSON).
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

NAIVE_INBOUNDS: dict[str, dict[str, Any]] = {
    "NAIVE_TCP": {
        "protocol": "naive", "network": "naive", "tls": "tls",
        "header_type": "", "port": 8446, "naive_network": "tcp",
        "sni": ["naive.example.com"],
    },
    "NAIVE_UDP": {
        "protocol": "naive", "network": "naive", "tls": "tls",
        "header_type": "", "port": 8447, "naive_network": "udp",
        "sni": ["naive.example.com"],
    },
    "VLESS_IN": {
        "protocol": "vless", "network": "tcp", "tls": "tls",
        "header_type": "", "port": 443, "sni": ["www.example.com"],
    },
}

NAIVE_HOSTS: dict[str, list[dict[str, Any]]] = {
    "NAIVE_TCP": [{
        "remark": "Naive · DE", "address": ["de.example.com"], "port": 8446,
        "sni": ["naive.example.com"], "host": [], "path": None,
        "alpn": "", "fingerprint": "", "tls": None,
    }],
    "NAIVE_UDP": [{
        "remark": "Naive H3", "address": ["de.example.com"], "port": 8447,
        "sni": ["naive.example.com"], "host": [], "path": None,
        "alpn": "", "fingerprint": "", "tls": None,
    }],
}


def _driver(settings=None):
    backend = FakeBackend(inbounds=NAIVE_INBOUNDS, hosts=NAIVE_HOSTS)
    return XrayDriver(settings or {}, backend=backend), backend


def _account(**settings) -> UserAccount:
    return UserAccount(user_id=1, username="alice", account_id="1.alice",
                       protocol="naive", settings=settings)


# --------------------------------------------------------------------- #
# registration
# --------------------------------------------------------------------- #

def test_naive_registered_on_the_xray_family_card():
    assert "naive" in XrayDriver.metadata.protocols


def test_account_model_and_settings_model():
    from app.models.proxy import NaiveSettings, ProxyTypes
    from xray_api.types.account import NaiveAccount

    assert ProxyTypes("naive") is ProxyTypes.Naive
    assert ProxyTypes.Naive.account_model is NaiveAccount
    assert ProxyTypes.Naive.settings_model is NaiveSettings
    settings = NaiveSettings.model_validate({"password": "pw"})
    assert settings.password == "pw"
    assert NaiveSettings.model_validate({}).password  # minted by default


def test_naive_account_username_none_falls_back_to_email():
    # Regression (live proof, cores13): stored NaiveSettings carry an
    # explicit username=None; building the core account from them must
    # not raise — None means "" (core falls back to the account email).
    from xray_api.types.account import NaiveAccount

    account = NaiveAccount(email="9.naive-proof.naive", password="pw",
                           username=None)
    assert account.username == ""
    from xray_api.proto.proxy.naive.config_pb2 import Account

    parsed = Account()
    parsed.ParseFromString(account.message.value)
    assert parsed.username == "" and parsed.password == "pw"


def test_naive_account_typed_message_matches_patched_core():
    from xray_api.types.account import NaiveAccount

    account = NaiveAccount(email="1.alice", password="s3cret", username="alice")
    message = account.message
    assert message.type == "xray.proxy.naive.Account"
    from xray_api.proto.proxy.naive.config_pb2 import Account

    parsed = Account()
    parsed.ParseFromString(message.value)
    assert (parsed.password, parsed.username) == ("s3cret", "alice")


def test_credential_key_derivation_covers_naive():
    from app.platform.credentials import derive, materialize_settings

    key = "00" * 16
    assert derive(key, "alice", "naive")["password"]
    settings = materialize_settings(key, "alice", "naive")
    assert settings["password"] == derive(key, "alice", "naive")["password"]


def test_legacy_backend_maps_naive_account_model():
    from app.cores.drivers.xray.backend import LegacyXrayBackend

    assert LegacyXrayBackend._ACCOUNT_MODELS["naive"] == "NaiveAccount"


# --------------------------------------------------------------------- #
# provisioning through the existing backend mechanism
# --------------------------------------------------------------------- #

def test_create_account_provisions_password_and_email_username():
    driver, backend = _driver()
    account = _account()
    asyncio.run(driver.create_account(account))
    assert {tag for tag, *_ in backend.added} == {"NAIVE_TCP", "NAIVE_UDP"}
    for _tag, protocol, email, settings in backend.added:
        assert protocol == "naive"
        assert email == "1.alice"
        assert settings["password"]  # minted on provision
        # Basic username defaults to the account email (the core fallback,
        # made explicit so core and delivered link agree)
        assert settings["username"] == "1.alice"


def test_create_account_keeps_explicit_username():
    driver, backend = _driver()
    asyncio.run(driver.create_account(_account(password="pw", username="bob")))
    assert backend.added
    assert all(s["username"] == "bob" and s["password"] == "pw"
               for *_rest, s in backend.added)


def test_naive_core_error_phrasings_map_to_typed_exceptions():
    # Regression (live proof, cores16): the fork's validator words its
    # errors "naive: user <email> not found" / "naive: Basic username
    # <name> already exists" — neither matched the stock-Xray regexes,
    # so both fell through to UnknownError. operations'
    # _alter_inbound_user only swallows EmailNotFoundError, so a
    # resume-after-suspend died on the remove step and never re-added
    # the user (permanent 407 until the next core restart).
    import grpc

    from xray_api.exceptions import (
        EmailExistsError,
        EmailNotFoundError,
        RelatedError,
    )

    class _Err(grpc.RpcError):
        def __init__(self, details):
            self._details = details

        def details(self):
            return self._details

    err = RelatedError(_Err("proxy/naive: naive: user 9.naive-proof not found"))
    assert isinstance(err, EmailNotFoundError) and err.email == "9.naive-proof"
    err = RelatedError(_Err(
        "proxy/naive: naive: Basic username 9.naive-proof already exists"))
    assert isinstance(err, EmailExistsError) and err.email == "9.naive-proof"
    # stock phrasings keep mapping exactly as before
    err = RelatedError(_Err("User 1.alice already exists."))
    assert isinstance(err, EmailExistsError) and err.email == "1.alice"
    err = RelatedError(_Err("User 1.alice not found."))
    assert isinstance(err, EmailNotFoundError) and err.email == "1.alice"


def test_clean_settings_defaults_username_to_core_email_not_account_id():
    # Regression (live proof, cores14): the delivered link presented the
    # platform account_id ("9.naive-proof.naive") as the Basic username
    # and the core answered every CONNECT with 407 — the core's client
    # identity is the legacy email ("9.naive-proof"), which is what an
    # empty stored username falls back to on the core side too.
    driver, _backend = _driver()
    account = UserAccount(user_id=2, username="naive-proof",
                          account_id="9.naive-proof.naive",
                          protocol="naive", settings={"password": "pw"})
    cleaned = driver._clean_settings(account)
    assert cleaned["username"] == "9.naive-proof"
    # an explicit stored username always wins
    account2 = UserAccount(user_id=2, username="naive-proof",
                           account_id="9.naive-proof.naive",
                           protocol="naive",
                           settings={"password": "pw", "username": "bob"})
    assert driver._clean_settings(account2)["username"] == "bob"


def test_suspend_removes_and_resume_readds():
    driver, backend = _driver()
    account = _account(password="pw")
    asyncio.run(driver.create_account(account))
    asyncio.run(driver.suspend_account("1.alice"))
    assert {tag for tag, _ in backend.removed} == {"NAIVE_TCP", "NAIVE_UDP", "VLESS_IN"}
    asyncio.run(driver.resume_account(account))
    assert len(backend.added) == 4  # 2 initial + 2 resumed


# --------------------------------------------------------------------- #
# delivery: raw link only
# --------------------------------------------------------------------- #

def test_describe_delivery_renders_naive_links():
    driver, _backend = _driver()
    profile = asyncio.run(driver.describe_delivery(_account(password="pw")))
    links = [a.content for s in profile.sections for a in s.artifacts
             if a.kind.value == "link"]
    assert len(links) == 2
    https_link = next(l for l in links if l.startswith("naive+https://"))
    quic_link = next(l for l in links if l.startswith("naive+quic://"))
    # username falls back to the account email, percent-quoted in userinfo
    assert https_link.startswith("naive+https://1.alice:pw@naive.example.com:8446#")
    assert quic_link.startswith("naive+quic://1.alice:pw@naive.example.com:8447#")


def test_client_config_items_are_raw_link_items_not_singbox():
    driver, _backend = _driver()
    items = asyncio.run(driver.client_config_items(_account(password="pw")))
    assert len(items) == 2
    for item in items:
        assert item.engine == "naive"  # NOT "sing-box": no such outbound
        assert item.payload["format"] == "share-url"
        assert item.payload["url"].startswith(("naive+https://", "naive+quic://"))


def test_delivery_renderer_quic_only_for_udp():
    from app.cores.delivery import share_url_for_outbound

    base = {"type": "naive", "server": "h.example.com", "server_port": 443,
            "username": "u", "password": "p",
            "tls": {"enabled": True, "server_name": "h.example.com"}}
    assert share_url_for_outbound(base, "r").startswith("naive+https://")
    assert share_url_for_outbound({**base, "network": "udp"}, "r").startswith(
        "naive+quic://")
    assert share_url_for_outbound({**base, "network": "tcp,udp"}, "r").startswith(
        "naive+https://")


def test_legacy_share_link_generator():
    from app.subscription.v2ray import V2rayShareLink

    conf = V2rayShareLink()
    conf.add(
        remark="Naive · DE",
        address="de.example.com",
        inbound={"protocol": "naive", "network": "naive", "path": "",
                 "port": 8446, "sni": "naive.example.com", "ais": "",
                 "naive_network": "tcp", "header_type": "",
                 "host": [], "multiMode": False},
        settings={"username": "1.alice", "password": "pw"},
    )
    assert conf.links == [
        "naive+https://1.alice:pw@naive.example.com:8446#Naive%20%C2%B7%20DE"]


def test_legacy_v2ray_json_config_naive_outbound():
    import json

    from app.subscription.v2ray import V2rayJsonConfig

    conf = V2rayJsonConfig()
    conf.add(
        remark="N", address="de.example.com",
        inbound={"protocol": "naive", "network": "naive", "path": "",
                 "port": 8446, "sni": "naive.example.com", "ais": "",
                 "naive_network": "udp", "header_type": "", "host": [],
                 "multiMode": False, "fragment_setting": "",
                 "noise_setting": "", "mux_enable": False,
                 "tls": "tls", "fp": ""},
        settings={"username": "1.alice", "password": "pw"},
    )
    rendered = conf.render()
    doc = json.loads(rendered) if isinstance(rendered, str) else rendered
    text = json.dumps(doc)
    assert '"naive"' in text and "1.alice" in text
    assert "_naive_wire" not in text  # internal marker never leaks


def test_listener_claims_follow_the_wire():
    driver, _backend = _driver()
    claims = asyncio.run(driver.listener_claims())
    naive_claims = {(c.protocol, c.transport) for c in claims
                    if c.protocol == "naive"}
    assert naive_claims == {("naive", "tcp"), ("naive", "udp")}


# --------------------------------------------------------------------- #
# studio bridge: inbound creation with cert + masquerade
# --------------------------------------------------------------------- #

def _wizard_entry(tmp_path, **overrides):
    entry = {
        "tag": "naive-in", "protocol": "naive", "port": 8446,
        "transport": "naive", "security": "tls",
        "sni": "naive.example.com",
        "naive_network": "tcp,udp",
        "masquerade_type": "proxy",
        "masquerade_url": "https://www.example.com",
    }
    entry.update(overrides)
    return entry


def test_studio_bridge_renders_naive_inbound(tmp_path):
    driver, _backend = _driver({"cert_dir": str(tmp_path / "certs")})
    native = driver._studio_entry_to_native(_wizard_entry(tmp_path))
    assert native["protocol"] == "naive"
    assert native["settings"]["clients"] == []
    assert native["settings"]["network"] == "tcp,udp"
    assert native["settings"]["masquerade"] == {
        "type": "proxy", "url": "https://www.example.com"}
    stream = native["streamSettings"]
    assert stream["network"] == "naive"
    assert stream["naiveSettings"] == {"network": "tcp,udp"}
    assert stream["security"] == "tls"
    certs = stream["tlsSettings"]["certificates"]
    assert len(certs) == 1 and certs[0]["certificateFile"]


def test_studio_bridge_naive_masquerade_variants(tmp_path):
    driver, _backend = _driver({"cert_dir": str(tmp_path / "certs")})
    native = driver._studio_entry_to_native(_wizard_entry(
        tmp_path, masquerade_type="string", masquerade_url="",
        masquerade_string="hello", masquerade_status_code=200))
    assert native["settings"]["masquerade"] == {
        "type": "string", "string": "hello", "statusCode": 200}
    native = driver._studio_entry_to_native(_wizard_entry(
        tmp_path, masquerade_type="404", masquerade_url=""))
    assert native["settings"]["masquerade"] == {"type": "404"}
    with __import__("pytest").raises(CoreError, match="masquerade"):
        driver._studio_entry_to_native(_wizard_entry(
            tmp_path, masquerade_type="file", masquerade_url="",
            masquerade_file=""))


def test_studio_bridge_naive_requires_tls_and_own_transport(tmp_path):
    driver, _backend = _driver({"cert_dir": str(tmp_path / "certs")})
    with __import__("pytest").raises(CoreError, match="requires security=tls"):
        driver._studio_entry_to_native(_wizard_entry(tmp_path, security="none"))
    with __import__("pytest").raises(CoreError, match="its own transport"):
        driver._studio_entry_to_native(_wizard_entry(tmp_path, transport="tcp"))
    with __import__("pytest").raises(CoreError, match="naive wire"):
        driver._studio_entry_to_native(_wizard_entry(
            tmp_path, naive_network="ws"))


def test_wizard_blueprint_offers_naive_with_masquerade_fields():
    from app.studio.wizard import blueprint_for

    protocols = {p["id"]: p for p in blueprint_for("xray")["protocols"]}
    naive = protocols["naive"]
    transport = naive["transports"][0]
    assert transport["id"] == "naive"
    security = transport["securities"][0]
    assert security["id"] == "tls"
    keys = {f["key"] for f in security["fields"]}
    assert {"naive_network", "masquerade_type", "masquerade_file",
            "masquerade_url", "masquerade_string",
            "masquerade_status_code"} <= keys
