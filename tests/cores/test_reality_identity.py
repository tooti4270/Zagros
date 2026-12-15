"""BUG 2 — REALITY identity must be persisted, never re-minted per apply.

Pre-fix: the wizard document carried no private key/shortIds, so every
xray apply and every sing-box render minted a fresh keypair + shortId,
invalidating every delivered customer config; and the legacy share
renderer wrote ``sid`` onto the catalog inbound AFTER copying it, so the
first subscription render shipped ``sid=`` empty.
"""
from __future__ import annotations

import asyncio
import copy
import json
import urllib.parse
from types import SimpleNamespace

import pytest

from app.cores.exceptions import CoreError
from app.cores.reality import public_from_private_text, resolve_reality
from app.cores.types import UserAccount
from app.studio.service import (
    ConfigStudioService,
    InboundSpec,
    InMemoryStudioStore,
)

REALITY = {"transport": "tcp", "security": "reality",
           "sni": "www.microsoft.com", "fingerprint": "chrome"}


class _XrayBackend:
    def __init__(self):
        self.applied: list[dict] = []

    def apply_config_document(self, document):
        self.applied.append(copy.deepcopy(document))


def _xray(tmp_path):
    from app.cores.drivers.xray.driver import XrayDriver

    backend = _XrayBackend()
    driver = XrayDriver(
        settings={"_runtime_mode": "node",
                  "config_path": str(tmp_path / "xray_config.json"),
                  "cert_dir": str(tmp_path / "certs")},
        backend=backend)
    return driver, backend


def _xray_reality(backend, tag="r1"):
    doc = backend.applied[-1]
    ib = next(i for i in doc["inbounds"] if i["tag"] == tag)
    return ib["streamSettings"]["realitySettings"]


class _SBBackend:
    def __init__(self, config_path):
        self.config_path = str(config_path)
        self.applied: list[dict] = []

    def apply_config(self, config):
        self.applied.append(copy.deepcopy(config))

    def is_running(self):
        return False

    def restart(self):
        pass


def _singbox(tmp_path, **settings):
    from app.cores.drivers.singbox.driver import SingBoxDriver

    backend = _SBBackend(tmp_path / "sing-box.json")
    driver = SingBoxDriver(
        settings={"work_dir": str(tmp_path),
                  "advertise_host": "vpn.example.com", **settings},
        backend=backend)
    return driver, backend


def _spec(tag="r1", port=443, **settings):
    return InboundSpec(tag=tag, listen="0.0.0.0", port=port,
                       protocol="vless", settings=settings)


# --------------------------------------------------------------------- #
# xray: apply twice + edit unrelated inbound → identical identity
# --------------------------------------------------------------------- #

def test_xray_apply_twice_and_unrelated_edit_keep_identity(tmp_path):
    driver, backend = _xray(tmp_path)
    doc = {"inbounds": [
        {"tag": "r1", "protocol": "vless", "listen": "0.0.0.0",
         "port": 443, **REALITY},
        {"tag": "plain", "protocol": "vless", "listen": "0.0.0.0",
         "port": 8080, "transport": "ws", "security": "none",
         "path": "/ws"},
    ]}
    normalized = driver.normalize_studio_document(doc)
    entry = normalized["inbounds"][0]
    assert entry["reality_private_key"] and entry["reality_short_ids"]
    assert entry["public_key"] == public_from_private_text(
        entry["reality_private_key"], tag="r1")
    # caller's document untouched (boot hydration diffs + persists)
    assert "reality_private_key" not in doc["inbounds"][0]

    asyncio.run(driver.apply_studio_document(normalized))
    first = _xray_reality(backend)
    asyncio.run(driver.apply_studio_document(normalized))
    assert _xray_reality(backend) == first

    edited = copy.deepcopy(normalized)
    edited["inbounds"][1]["port"] = 8081  # unrelated inbound edit
    asyncio.run(driver.apply_studio_document(edited))
    assert _xray_reality(backend) == first
    assert first["privateKey"] == entry["reality_private_key"]
    assert first["shortIds"] == entry["reality_short_ids"]
    assert first["publicKey"] == entry["public_key"]


def test_xray_migration_harvests_native_config(tmp_path):
    driver, _backend = _xray(tmp_path)
    private, public, shorts = resolve_reality({}, tag="seed")
    (tmp_path / "xray_config.json").write_text(json.dumps({"inbounds": [{
        "tag": "r1", "protocol": "vless", "port": 443,
        "streamSettings": {"security": "reality", "realitySettings": {
            "privateKey": private, "publicKey": "stale-pasted",
            "shortIds": shorts}}}]}))
    legacy = {"inbounds": [{"tag": "r1", "protocol": "vless",
                            "listen": "0.0.0.0", "port": 443,
                            "public_key": "stale-pasted", **REALITY}]}
    normalized = driver.normalize_studio_document(legacy)
    entry = normalized["inbounds"][0]
    # listener truth adopted; stale pasted public_key repaired
    assert entry["reality_private_key"] == private
    assert entry["reality_short_ids"] == shorts
    assert entry["public_key"] == public


# --------------------------------------------------------------------- #
# sing-box: render stable, delivery pbk/sid match the applied listener
# --------------------------------------------------------------------- #

def test_singbox_render_stable_and_delivery_matches(tmp_path):
    driver, backend = _singbox(tmp_path)
    account = UserAccount(
        user_id=1, username="bob", account_id="1.bob", protocol="vless",
        enabled=True,
        settings={"id": "b831381d-6324-4d53-ad4f-8cda48b30811"})
    driver._accounts[account.account_id] = account
    doc = {"inbounds": [{"tag": "r1", "protocol": "vless",
                         "listen": "0.0.0.0", "port": 443, **REALITY}]}
    asyncio.run(driver.apply_studio_document(doc))
    applied = backend.applied[-1]["inbounds"][0]["tls"]["reality"]
    # identity persisted into the driver's studio document
    entry = driver._studio_doc["inbounds"][0]
    assert entry["reality_private_key"] == applied["private_key"]
    assert entry["reality_short_ids"] == applied["short_id"]

    for _ in range(2):
        rendered = driver.render_config()
        reality = rendered["inbounds"][0]["tls"]["reality"]
        assert reality["private_key"] == applied["private_key"]
        assert reality["short_id"] == applied["short_id"]

    profile = asyncio.run(driver.describe_delivery(account))
    links = [a.content for s in profile.sections for a in s.artifacts
             if a.content and a.content.startswith("vless://")]
    assert links, profile
    query = urllib.parse.parse_qs(urllib.parse.urlparse(links[0]).query)
    assert query["pbk"] == [public_from_private_text(
        applied["private_key"], tag="r1")]
    assert query["sid"] == applied["short_id"]


def test_singbox_migration_harvests_rendered_config(tmp_path):
    driver, _backend = _singbox(tmp_path)
    private, public, shorts = resolve_reality({}, tag="seed")
    (tmp_path / "sing-box.json").write_text(json.dumps({"inbounds": [{
        "type": "vless", "tag": "r1", "listen_port": 443,
        "tls": {"enabled": True, "reality": {
            "enabled": True, "private_key": private,
            "short_id": shorts}}}]}))
    legacy = {"inbounds": [{"tag": "r1", "protocol": "vless",
                            "listen": "0.0.0.0", "port": 443, **REALITY}]}
    entry = driver.normalize_studio_document(legacy)["inbounds"][0]
    assert entry["reality_private_key"] == private
    assert entry["reality_short_ids"] == shorts
    assert entry["public_key"] == public


# --------------------------------------------------------------------- #
# studio transaction: create persists, UI edit + rename preserve,
# clone mints fresh
# --------------------------------------------------------------------- #

def test_studio_create_edit_rename_clone(tmp_path):
    driver, backend = _xray(tmp_path)
    store = InMemoryStudioStore()
    asyncio.run(store.save_document("xray", {"inbounds": []}))
    svc = ConfigStudioService(store)

    async def materialize(doc):
        await driver.apply_studio_document(doc)

    asyncio.run(svc.wizard_create(
        driver, _spec(**REALITY), materialize=materialize))
    doc = asyncio.run(store.get_document("xray"))
    created = doc["inbounds"][0]
    assert created["reality_private_key"]
    assert created["reality_short_ids"]
    assert created["public_key"] == public_from_private_text(
        created["reality_private_key"], tag="r1")
    identity = (created["reality_private_key"],
                created["reality_short_ids"], created["public_key"])
    assert _xray_reality(backend)["privateKey"] == identity[0]

    # idempotent replay of the UI-shaped create (no reality_* sent)
    replay = asyncio.run(svc.wizard_create(
        driver, _spec(**REALITY), materialize=materialize))
    assert replay.changed is False

    # UI-shaped edit (form carries no private key) preserves identity
    asyncio.run(svc.wizard_update(
        driver, "r1", _spec(port=8443, **REALITY),
        materialize=materialize))
    doc = asyncio.run(store.get_document("xray"))
    edited = doc["inbounds"][0]
    assert edited["port"] == 8443
    assert (edited["reality_private_key"], edited["reality_short_ids"],
            edited["public_key"]) == identity
    assert _xray_reality(backend)["privateKey"] == identity[0]

    # rename preserves identity too
    asyncio.run(svc.wizard_update(
        driver, "r1", _spec(tag="r2", port=8443, **REALITY),
        materialize=materialize))
    doc = asyncio.run(store.get_document("xray"))
    renamed = doc["inbounds"][0]
    assert renamed["tag"] == "r2"
    assert renamed["reality_private_key"] == identity[0]
    assert renamed["reality_short_ids"] == identity[1]

    # clone: copying the stored entry under a new tag mints FRESH keys
    clone_settings = {k: v for k, v in renamed.items()
                      if k not in ("tag", "listen", "port", "protocol")}
    asyncio.run(svc.wizard_create(
        driver, _spec(tag="r3", port=9443, **clone_settings),
        materialize=materialize))
    doc = asyncio.run(store.get_document("xray"))
    clone = next(e for e in doc["inbounds"] if e["tag"] == "r3")
    assert clone["reality_private_key"] != identity[0]
    assert clone["reality_short_ids"] != identity[1]
    assert clone["public_key"] == public_from_private_text(
        clone["reality_private_key"], tag="r3")
    original = next(e for e in doc["inbounds"] if e["tag"] == "r2")
    assert original["reality_private_key"] == identity[0]


# --------------------------------------------------------------------- #
# validation: public_key footgun + malformed identity refused
# --------------------------------------------------------------------- #

def test_public_key_mismatch_and_alone_rejected(tmp_path):
    driver, _backend = _xray(tmp_path)
    private, _public, _shorts = resolve_reality({}, tag="seed")
    _p2, other_public, _s2 = resolve_reality({}, tag="seed2")

    mismatch = {"inbounds": [{"tag": "r1", "protocol": "vless",
                              "listen": "0.0.0.0", "port": 443,
                              "reality_private_key": private,
                              "public_key": other_public, **REALITY}]}
    with pytest.raises(CoreError, match="does not match"):
        driver.normalize_studio_document(mismatch)
    with pytest.raises(CoreError, match="does not match"):
        driver._studio_entry_to_native(dict(mismatch["inbounds"][0]))

    alone = {"inbounds": [{"tag": "r1", "protocol": "vless",
                           "listen": "0.0.0.0", "port": 443,
                           "public_key": other_public, **REALITY}]}
    with pytest.raises(CoreError, match="public_key alone"):
        driver.normalize_studio_document(alone)

    sb_driver, _sb = _singbox(tmp_path / "sb")
    with pytest.raises(CoreError, match="does not match"):
        sb_driver._studio_entry_to_native(dict(mismatch["inbounds"][0]))


@pytest.mark.parametrize("patch", [
    {"reality_private_key": "not-a-key"},
    {"reality_private_key": "AAAA"},  # decodes, but not 32 bytes
    {"reality_short_ids": []},
    {"reality_short_ids": ["xyz"]},
    {"reality_short_ids": ["abc"]},          # odd length
    {"reality_short_ids": ["a" * 18]},       # > 16 hex chars
    {"reality_short_ids": "ab12"},           # not a list
])
def test_malformed_reality_identity_rejected(tmp_path, patch):
    driver, _backend = _xray(tmp_path)
    entry = {"tag": "r1", "protocol": "vless", "listen": "0.0.0.0",
             "port": 443, **REALITY, **patch}
    with pytest.raises(CoreError):
        driver.normalize_studio_document({"inbounds": [entry]})


# --------------------------------------------------------------------- #
# legacy subscription links: sid present on FIRST render, never stale
# --------------------------------------------------------------------- #

def test_generate_links_sid_first_render_and_after_rotation(monkeypatch):
    from app.models.proxy import ProxyTypes
    from app.subscription import share

    catalog = {
        "network": "tcp", "protocol": "vless", "port": 443,
        "tls": "reality", "sni": ["www.microsoft.com"], "host": [],
        "path": "", "header_type": "", "fp": "chrome",
        "allowinsecure": "", "pbk": "PUBKEY", "sids": ["ab12cd34"],
    }
    host = {"sni": [], "host": [], "address": ["203.0.113.7"],
            "path": None, "port": None, "tls": None, "alpn": [],
            "fingerprint": "", "allowinsecure": "", "mux_enable": False,
            "fragment_setting": None, "noise_setting": None,
            "random_user_agent": "", "use_sni_as_host": False,
            "remark": "host"}
    monkeypatch.setattr(share, "xray", SimpleNamespace(
        config=SimpleNamespace(inbounds_by_tag={"r1": catalog}),
        hosts={"r1": [host]}))

    class _Settings:
        def model_dump(self):
            return {"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}

    def render():
        links = share.generate_v2ray_links(
            {ProxyTypes.VLESS: _Settings()}, {ProxyTypes.VLESS: ["r1"]},
            {"username": "u1", "status": "active", "expire": None,
             "data_limit": None, "used_traffic": 0}, reverse=False)
        assert len(links) == 1
        return urllib.parse.parse_qs(
            urllib.parse.urlparse(links[0]).query)

    first = render()
    assert first["sid"] == ["ab12cd34"]  # never sid= on first render
    assert first["pbk"] == ["PUBKEY"]
    assert "sid" not in catalog  # catalog never mutated

    catalog["sids"] = ["99887766"]  # rotation
    second = render()
    assert second["sid"] == ["99887766"]  # not stale
    assert "sid" not in catalog
