"""Mieru core — config rendering, provisioning, stats parsing, links."""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.cores.drivers.mieru.backend import (  # noqa: E402
    MITA_TARBALL_SHA256,
    parse_mieru_metrics,
    render_mieru_config,
    transport_protocols,
)
from app.cores.drivers.mieru.driver import MieruDriver  # noqa: E402
from app.cores.exceptions import CoreError  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.fakes import FakeMieruBackend  # noqa: E402

INBOUND = {"tag": "mieru-12012", "protocol": "mieru", "listen": "0.0.0.0",
           "port": 12012, "transport": "tcp"}


def _driver(tmp: str) -> tuple[MieruDriver, FakeMieruBackend]:
    backend = FakeMieruBackend(work_dir=tmp)
    driver = MieruDriver(settings={
        "work_dir": tmp, "advertise_host": "vpn.example.test",
        "inbounds": [dict(INBOUND)]}, backend=backend)
    return driver, backend


def _account(pw: str = "s3cret-pw") -> UserAccount:
    return UserAccount(user_id=7, username="alice", account_id="7.alice",
                       protocol="mieru", settings={"password": pw})


def test_transport_protocols() -> None:
    assert transport_protocols("tcp") == ["TCP"]
    assert transport_protocols("udp") == ["UDP"]
    assert transport_protocols("tcp+udp") == ["TCP", "UDP"]
    assert transport_protocols(None) == ["TCP"]


def test_render_config_shape() -> None:
    text = render_mieru_config(INBOUND, [
        {"account_id": "7.alice", "password": "pw1"},
        {"account_id": "8.bob", "password": ""},  # cannot auth — omitted
    ])
    cfg = json.loads(text)
    assert cfg["portBindings"] == [{"port": 12012, "protocol": "TCP"}]
    assert cfg["users"] == [{"name": "7.alice", "password": "pw1"}]
    assert "allowPrivateIP" not in text and "allowLoopbackIP" not in text
    udp = json.loads(render_mieru_config(
        {**INBOUND, "transport": "tcp+udp"},
        [{"account_id": "7.alice", "password": "pw1"}]))
    assert [b["protocol"] for b in udp["portBindings"]] == ["TCP", "UDP"]


def test_parse_metrics_locates_json_in_log_noise() -> None:
    out = ('2026 INFO starting\n{"users": {"7.alice": '
           '{"DownloadBytes": 300, "UploadBytes": 120}, '
           '"8.bob": {"DownloadBytes": 0, "UploadBytes": 5}}}\n done')
    assert parse_mieru_metrics(out) == {"7.alice": (120, 300), "8.bob": (5, 0)}
    try:
        parse_mieru_metrics("no json here")
        raise AssertionError("expected CoreError")
    except CoreError:
        pass


def test_provisioning_and_suspend_render() -> None:
    async def run() -> None:
        with __import__("tempfile").TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            account = _account()
            await driver.create_account(account)
            assert backend.accounts["7.alice"]["password"] == "s3cret-pw"
            rendered_accounts = driver._persisted_accounts()
            assert rendered_accounts == [
                {"account_id": "7.alice", "password": "s3cret-pw"}]
            await driver.suspend_account("7.alice")
            assert driver._persisted_accounts() == []  # render excludes it
            await driver.resume_account(account)
            assert len(driver._persisted_accounts()) == 1
            await driver.delete_account("7.alice")
            assert backend.accounts == {}
            await driver.delete_account("7.alice")  # idempotent

    asyncio.run(run())


def test_usage_delta_counted_once_per_inbound() -> None:
    async def run() -> None:
        with __import__("tempfile").TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            await driver.start()
            backend.metrics = {"7.alice": (100, 900)}
            first = await driver.get_usage()
            assert [(r.uplink_bytes, r.downlink_bytes) for r in first] == [(100, 900)]
            assert await driver.get_usage() == []  # no double count
            backend.metrics = {"7.alice": (150, 1000)}
            second = await driver.get_usage()
            assert [(r.uplink_bytes, r.downlink_bytes) for r in second] == [(50, 100)]
            backend.metrics = {"7.alice": (10, 10)}  # daemon restart/reset
            third = await driver.get_usage()
            assert [(r.uplink_bytes, r.downlink_bytes) for r in third] == [(10, 10)]

    asyncio.run(run())


def test_client_link() -> None:
    async def run() -> None:
        with __import__("tempfile").TemporaryDirectory() as tmp:
            driver, _backend = _driver(tmp)
            account = _account()
            await driver.create_account(account)
            config = await driver.build_client_config(account)
            url = urlparse(config.payload["url"])
            assert url.scheme == "mierus"
            assert url.hostname == "vpn.example.test"
            assert url.username == "7.alice"
            assert url.password == "s3cret-pw"
            qs = parse_qs(url.query)
            assert qs["port"] == ["12012"] and qs["protocol"] == ["TCP"]
            assert qs["profile"] == ["default"]
            items = await driver.client_config_items(account)
            assert len(items) == 1 and items[0].inbound_tag == "mieru-12012"

    asyncio.run(run())


def test_install_pin_is_recorded() -> None:
    # supply-chain pin present for both supported arches (fork-verified)
    assert len(MITA_TARBALL_SHA256["amd64"]) == 64
    assert len(MITA_TARBALL_SHA256["arm64"]) == 64


def test_validate_studio_document() -> None:
    driver, _ = _driver("/tmp/zg-mieru-validate")
    errors = driver.validate_studio_document({"inbounds": [
        {"tag": "a", "protocol": "mieru", "port": 12012, "transport": "tcp"},
        {"tag": "b", "protocol": "mieru", "port": 12012, "transport": "tcp+udp"},
        {"tag": "c", "protocol": "mieru", "port": 0, "transport": "tcp"},
        {"tag": "d", "protocol": "mieru", "port": 12013, "transport": "gre"},
    ]})
    assert any("12012/TCP" in e for e in errors)
    assert any("invalid port" in e for e in errors)
    assert any("invalid transport" in e for e in errors)


def test_delivery_provisions_before_minting_link() -> None:
    """Regression: build_client_config on a never-provisioned account
    must upsert the minted password into the mita store + render it,
    or the delivered link's handshake is rejected by mita."""
    async def run() -> None:
        with __import__("tempfile").TemporaryDirectory() as tmp:
            driver, backend = _driver(tmp)
            account = _account(pw="")
            account.settings = {}
            assert backend.accounts == {}
            config = await driver.build_client_config(account)
            url = urlparse(config.payload["url"])
            assert url.password
            # store + render carry exactly the delivered password
            assert backend.accounts["7.alice"]["password"] == url.password
            assert backend.accounts["7.alice"]["enabled"] is True
            rendered_accounts = backend.rendered[1]
            assert rendered_accounts == [
                {"account_id": "7.alice", "password": url.password}]
            assert config.payload["password"] == url.password
            # second delivery: same password, no rotation
            again = await driver.build_client_config(account)
            assert urlparse(again.payload["url"]).password == url.password
            # items path provisions too (fresh account, preset password)
            bob = UserAccount(user_id=8, username="bob",
                              account_id="8.bob", protocol="mieru",
                              settings={"password": "bob-pw"})
            items = await driver.client_config_items(bob)
            assert urlparse(items[0].payload["url"]).password == "bob-pw"
            assert backend.accounts["8.bob"]["password"] == "bob-pw"
            # store password adopted when account carries none
            carol = UserAccount(user_id=9, username="carol",
                                account_id="9.carol", protocol="mieru",
                                settings={})
            backend.accounts["9.carol"] = {
                "password": "stored-pw", "enabled": True}
            cfg = await driver.build_client_config(carol)
            assert urlparse(cfg.payload["url"]).password == "stored-pw"
            assert backend.accounts["9.carol"]["password"] == "stored-pw"

    asyncio.run(run())
