"""Telegram WEB (telemt) core: render, validation, accounting, suspend."""
from __future__ import annotations

import asyncio

import pytest

from app.cores.drivers.telegram_web.backend import (
    TELEMT_TARBALL_SHA256,
    TELEMT_VERSION,
    render_haproxy_config,
    render_telemt_config,
)
from app.cores.drivers.telegram_web.driver import TelegramWebDriver
from app.cores.exceptions import CoreError
from app.cores.types import UserAccount
from tests.cores.fakes import FakeTelemtBackend

INBOUND = {
    "tag": "telegram-web-443", "protocol": "web", "listen": "0.0.0.0",
    "port": 443, "hostname": "proxy.example.test", "carrier": "https",
    "secret_mode": "dd", "public_ip": "203.0.113.7",
}


def _driver(tmp_path) -> tuple[TelegramWebDriver, FakeTelemtBackend]:
    backend = FakeTelemtBackend(work_dir=str(tmp_path))
    driver = TelegramWebDriver(settings={
        "work_dir": str(tmp_path), "advertise_host": "203.0.113.7",
        "inbounds": [dict(INBOUND)],
    }, backend=backend)
    return driver, backend


def _account(name: str = "alice") -> UserAccount:
    return UserAccount(user_id=7, username=name, account_id=f"7.{name}",
                       protocol="web", settings={})


def test_pin_is_recorded():
    assert TELEMT_VERSION == "3.5.17"
    assert set(TELEMT_TARBALL_SHA256) == {"x86_64", "aarch64"}
    assert all(len(v) == 64 for v in TELEMT_TARBALL_SHA256.values())


def test_render_telemt_config_shape():
    text = render_telemt_config(
        inbounds=[dict(INBOUND)],
        accounts=[{"account_id": "7.alice",
                   "secret": "0123456789abcdef0123456789abcdef",
                   "ad_tag": ""}],
        web_port=18080, api_port=23457, metrics_port=23458,
        api_token="tok", decoy_dir="/tmp/decoy")
    assert 'host = "proxy.example.test"' in text
    assert 'public_addr = "203.0.113.7:443"' in text
    assert 'transport = "web"' in text
    assert 'ip = "127.0.0.1"' in text  # WEB listener never public
    assert 'secret_mode = "dd"' in text
    assert "show = []" in text  # links (secrets) never logged
    assert "use_middle_proxy = false" in text


def test_render_ad_tag_engages_middle_proxy():
    text = render_telemt_config(
        inbounds=[dict(INBOUND)],
        accounts=[{"account_id": "7.alice",
                   "secret": "0123456789abcdef0123456789abcdef",
                   "ad_tag": "ab" * 16}],
        web_port=18080, api_port=23457, metrics_port=23458,
        api_token="tok", decoy_dir="/tmp/decoy")
    assert "use_middle_proxy = true" in text
    assert "[access.user_ad_tags]" in text


def test_render_haproxy_terminator():
    text = render_haproxy_config(
        cert_files=["/work/certs/proxy.example.test.pem"], web_port=18080)
    assert "bind 0.0.0.0:443 ssl crt /work/certs/proxy.example.test.pem" in text
    assert "alpn h2,http/1.1" in text
    assert "X-Forwarded-For %[src]" in text
    assert "server telemt 127.0.0.1:18080" in text
    assert "log" not in text.split("frontend")[1]  # no capability logging


def test_validation_rejects_ip_and_bad_carrier(tmp_path):
    driver, _ = _driver(tmp_path)
    errors = driver.validate_studio_document({"inbounds": [
        {**INBOUND, "hostname": "203.0.113.7"}]})
    assert errors and "hostname" in errors[0]
    errors = driver.validate_studio_document({"inbounds": [
        {**INBOUND, "carrier": "carrier-pigeon"}]})
    assert any("carrier" in e for e in errors)
    errors = driver.validate_studio_document({"inbounds": [
        {**INBOUND, "secret_mode": "ee"}]})
    assert any("secret" in e for e in errors)
    assert driver.validate_studio_document(
        {"inbounds": [dict(INBOUND)]}) == []


def test_link_delivery_dd_and_plain(tmp_path):
    async def run():
        driver, _ = _driver(tmp_path)
        account = _account()
        await driver.create_account(account)
        config = await driver.build_client_config(account)
        secret = account.settings["secret"]
        assert config.payload["url"] == (
            f"tg://webproxy?server=proxy.example.test&secret=dd{secret}")
        driver.settings["inbounds"][0]["secret_mode"] = "plain"
        config = await driver.build_client_config(account)
        assert config.payload["url"].endswith(f"secret={secret}")
    asyncio.run(run())


def test_suspend_live_cuts_then_unrenders(tmp_path):
    async def run():
        driver, backend = _driver(tmp_path)
        await driver.start()
        account = _account()
        await driver.create_account(account)
        assert backend.rendered[1][0]["account_id"] == "7.alice"
        await driver.suspend_account("7.alice")
        assert backend.disabled == ["7.alice"]  # live-session cut first
        assert backend.rendered[1] == []        # then admission removed
        await driver.resume_account(account)
        assert backend.rendered[1][0]["account_id"] == "7.alice"
        # API disable override survives reloads; resume must clear it
        assert backend.enabled_calls == ["7.alice", "7.alice"]
        await driver.delete_account("7.alice")
        assert backend.disabled == ["7.alice", "7.alice"]
        assert backend.rendered[1] == []
    asyncio.run(run())


def test_usage_exactly_once_and_online(tmp_path):
    async def run():
        driver, backend = _driver(tmp_path)
        await driver.start()
        await driver.create_account(_account())
        first = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in first] == [
            (1000, 2000)]
        assert await driver.get_usage() == []  # no double count
        backend.metrics_text = (
            'telemt_user_octets_from_client_total{user="7.alice"} 1500\n'
            'telemt_user_octets_to_client_total{user="7.alice"} 2600\n'
            'telemt_user_connections_current{user="7.alice"} 2\n')
        second = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in second] == [
            (500, 600)]
        online = await driver.get_online_devices()
        assert [d.account_id for d in online] == ["7.alice"]
        assert online[0].metadata["connections"] == 2
    asyncio.run(run())


def test_no_inbound_start_is_honest(tmp_path):
    async def run():
        backend = FakeTelemtBackend(work_dir=str(tmp_path))
        driver = TelegramWebDriver(
            settings={"work_dir": str(tmp_path), "inbounds": []},
            backend=backend)
        with pytest.raises(CoreError, match="no inbound"):
            await driver.start()
        status = await driver.status()
        assert "no inbound" in (status.message or "")
    asyncio.run(run())


def test_bad_ad_tag_rejected(tmp_path):
    async def run():
        driver, _ = _driver(tmp_path)
        account = _account()
        account.settings["ad_tag"] = "not-hex"
        with pytest.raises(CoreError, match="ad_tag"):
            await driver.create_account(account)
    asyncio.run(run())
