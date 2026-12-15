"""Web Proxy core (GOST v3) — desired render, provisioning, fold, links."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.cores.delivery import DeliveryContext  # noqa: E402
from app.cores.drivers.webproxy.backend import (  # noqa: E402
    GOST_TARBALL_SHA256, auther_name, build_desired, handler_type,
    quota_name, user_service_name,
)
from app.cores.drivers.webproxy.driver import WebProxyDriver  # noqa: E402
from app.cores.exceptions import CoreError  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402
from tests.cores.fakes import FakeGostBackend  # noqa: E402

INBOUND = {"tag": "wp-main", "protocol": "http", "listen": "0.0.0.0",
           "port": 31000, "port_count": 10, "protocols": ["http", "socks5"]}


def _driver(tmp: str) -> tuple[WebProxyDriver, FakeGostBackend]:
    backend = FakeGostBackend(work_dir=tmp)
    driver = WebProxyDriver(settings={
        "work_dir": tmp, "advertise_host": "vpn.example.test",
        "inbounds": [dict(INBOUND)]}, backend=backend)
    return driver, backend


def _account(user: int = 7, name: str = "alice", protocol: str = "http",
             **kw) -> UserAccount:
    settings = {"password": "s3cret-pw", "inbound_tags": ["wp-main"]}
    settings.update(kw.pop("settings", {}))
    return UserAccount(user_id=user, username=name,
                       account_id=f"{user}.{name}.{protocol}",
                       protocol=protocol, settings=settings, **kw)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------- #
# desired render                                                          #
# ---------------------------------------------------------------------- #

def test_handler_type_matrix() -> None:
    assert handler_type(["http"]) == "http"
    assert handler_type(["socks5"]) == "socks5"
    assert handler_type(["http", "socks5"]) == "auto"
    assert handler_type([]) == "auto"


def test_desired_render_shape(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))
    run(driver.create_account(_account()))
    desired = backend.applied[-1]
    # per-account auther carries the user's proxy credentials
    auther = desired["authers"][auther_name("wp-main", "7.alice.http")]
    assert auther["auths"] == [{"username": "alice", "password": "s3cret-pw"}]
    # the user's own proxy service on the first port of the range:
    # auto handler (both protocols), its auther, its three quotas
    svc = desired["services"][user_service_name("wp-main", "7.alice.http")]
    assert svc["addr"] == ":31000"
    assert svc["handler"] == {"type": "auto",
                              "auther": auther_name("wp-main", "7.alice.http"),
                              "metadata": {"udp": True}}
    assert svc["listener"] == {"type": "tcp",
                               "metadata": {"backlog": 4096,
                                            "keepalive": True}}
    assert svc["quotas"] == [quota_name("i", "wp-main", "7.alice.http"),
                             quota_name("o", "wp-main", "7.alice.http"),
                             quota_name("t", "wp-main", "7.alice.http")]
    # three quotas: in / out / total, all with stable file stores
    quotas = desired["quotas"]
    assert quotas[quota_name("i", "wp-main", "7.alice.http")]["direction"] == "in"
    assert quotas[quota_name("o", "wp-main", "7.alice.http")]["direction"] == "out"
    total = quotas[quota_name("t", "wp-main", "7.alice.http")]
    assert total["direction"] == "total" and "limit" not in total
    for quota in quotas.values():
        assert quota["store"]["type"] == "file"
        assert quota["store"]["file"].endswith(f"{quota['name']}.json")


def test_desired_total_quota_carries_data_limit(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))
    run(driver.create_account(_account(data_limit_bytes=5_000_000)))
    total = backend.applied[-1]["quotas"][
        quota_name("t", "wp-main", "7.alice.http")]
    # GOST's byte parser needs the unit suffix — a bare number would
    # silently parse as limit 0 (no cap) in the daemon.
    assert total["limit"] == "5000000B"


def test_pinned_release_checksums_recorded() -> None:
    assert set(GOST_TARBALL_SHA256) == {"amd64", "arm64"}
    assert all(len(v) == 64 for v in GOST_TARBALL_SHA256.values())


# ---------------------------------------------------------------------- #
# provisioning                                                            #
# ---------------------------------------------------------------------- #

def test_port_allocation_is_stable_and_sequential(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        await driver.create_account(_account())
        await driver.create_account(_account(8, "bob", "socks5"))
        state = backend.state_on_disk()
        assert state["accounts"]["7.alice.http"]["tags"]["wp-main"]["port"] == 31000
        assert state["accounts"]["8.bob.socks5"]["tags"]["wp-main"]["port"] == 31001
        # re-provision keeps the same port
        await driver.create_account(_account())
        state = backend.state_on_disk()
        assert state["accounts"]["7.alice.http"]["tags"]["wp-main"]["port"] == 31000
        # deleting frees the port for the next user
        await driver.delete_account("7.alice.http")
        await driver.create_account(_account(9, "carol"))
        state = backend.state_on_disk()
        assert state["accounts"]["9.carol.http"]["tags"]["wp-main"]["port"] == 31000

    run(main())


def test_port_range_exhaustion_is_loud(tmp_path) -> None:
    driver, _ = _driver(str(tmp_path))

    async def main() -> None:
        for i in range(10):
            await driver.create_account(_account(100 + i, f"u{i}"))
        with pytest.raises(CoreError, match="exhausted"):
            await driver.create_account(_account(999, "overflow"))

    run(main())


def test_credentials_generated_once_and_resume_safe(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        account = _account(settings={"inbound_tags": ["wp-main"]})
        await driver.create_account(account)
        password = account.settings["proxy_password"]
        assert password and account.settings["proxy_username"] == "alice"
        # resume with EMPTY settings (the panel's sync path) must not rotate
        await driver.resume_account(UserAccount(
            user_id=7, username="alice", account_id="7.alice.http",
            protocol="http", enabled=True, settings={}))
        state = backend.state_on_disk()
        assert state["accounts"]["7.alice.http"]["proxy_password"] == password

    run(main())


def test_suspend_removes_service_and_auther(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        await driver.start()
        await driver.create_account(_account())
        await driver.suspend_account("7.alice.http")
        objects = backend.objects
        assert user_service_name("wp-main", "7.alice.http") not in \
            objects["services"]
        assert auther_name("wp-main", "7.alice.http") not in objects["authers"]
        # quotas survive suspension — the counters must not reset
        assert quota_name("t", "wp-main", "7.alice.http") in objects["quotas"]
        await driver.resume_account(_account())
        objects = backend.objects
        assert user_service_name("wp-main", "7.alice.http") in \
            objects["services"]
        assert objects["authers"][auther_name("wp-main", "7.alice.http")]

    run(main())


def test_rotate_credentials_changes_password(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        account = _account()
        await driver.create_account(account)
        old = account.settings["proxy_password"]
        rotated = await driver.rotate_credentials(account)
        assert rotated.settings["proxy_password"] != old
        auther = backend.applied[-1]["authers"][
            auther_name("wp-main", "7.alice.http")]
        assert auther["auths"][0]["password"] == \
            rotated.settings["proxy_password"]

    run(main())


def test_wrong_protocol_rejected(tmp_path) -> None:
    driver, _ = _driver(str(tmp_path))
    bad = UserAccount(user_id=7, username="alice", account_id="7.alice.vless",
                      protocol="vless", settings={})
    with pytest.raises(CoreError, match="Web Proxy"):
        run(driver.create_account(bad))


# ---------------------------------------------------------------------- #
# usage fold — exactly once                                               #
# ---------------------------------------------------------------------- #

def test_usage_fold_counts_exactly_once(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        await driver.start()
        await driver.create_account(_account())
        backend.add_traffic("7.alice.http", "wp-main", 100, 900)
        records = await driver.get_usage()
        assert [(r.account_id, r.uplink_bytes, r.downlink_bytes)
                for r in records] == [("7.alice.http", 100, 900)]
        # second read: nothing new
        assert await driver.get_usage() == []
        backend.add_traffic("7.alice.http", "wp-main", 50, 50)
        records = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in records] == [(50, 50)]

    run(main())


def test_usage_fold_survives_snapshot_restore(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        await driver.start()
        await driver.create_account(_account())
        backend.add_traffic("7.alice.http", "wp-main", 100, 900)
        await driver.get_usage()
        snapshot = driver.usage_tracker_snapshot()
        # a fresh driver (panel restart) restored from the snapshot must
        # not re-emit the folded bytes
        driver2, _ = _driver(str(tmp_path))
        driver2._backend = backend
        driver2.restore_usage_baselines(snapshot)
        assert await driver2.get_usage() == []
        backend.add_traffic("7.alice.http", "wp-main", 5, 5)
        records = await driver2.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in records] == [(5, 5)]

    run(main())


def test_usage_counter_reset_is_new_generation(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        await driver.start()
        await driver.create_account(_account())
        backend.add_traffic("7.alice.http", "wp-main", 100, 900)
        await driver.get_usage()
        # quota store lost: counters restart from zero — the new value
        # is genuinely new traffic, emitted whole, never negative
        name_i = quota_name("i", "wp-main", "7.alice.http")
        name_o = quota_name("o", "wp-main", "7.alice.http")
        backend.quota_used[name_i] = 30
        backend.quota_used[name_o] = 40
        records = await driver.get_usage()
        assert [(r.uplink_bytes, r.downlink_bytes) for r in records] == [(30, 40)]

    run(main())


def test_delete_account_keeps_unfolded_tail_as_pending(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        await driver.start()
        await driver.create_account(_account())
        backend.add_traffic("7.alice.http", "wp-main", 10, 20)
        await driver.delete_account("7.alice.http")
        # re-created later: the tail folds on the next read, once
        await driver.create_account(_account())
        records = await driver.get_usage(["7.alice.http"])
        assert [(r.uplink_bytes, r.downlink_bytes) for r in records] == [(10, 20)]
        assert await driver.get_usage(["7.alice.http"]) == []

    run(main())


# ---------------------------------------------------------------------- #
# studio document                                                         #
# ---------------------------------------------------------------------- #

def test_studio_document_validation() -> None:
    driver, _ = _driver("/tmp/wp-validate")
    assert driver.validate_studio_document({"inbounds": [dict(INBOUND)]}) == []
    overlap = {"inbounds": [dict(INBOUND),
                            {**INBOUND, "tag": "wp-two", "port": 31005}]}
    assert any("overlap" in e for e in driver.validate_studio_document(overlap))
    spill = {"inbounds": [{**INBOUND, "port": 65530, "port_count": 10}]}
    assert any("exceeds" in e for e in driver.validate_studio_document(spill))
    normalised = driver.normalize_studio_document(
        {"inbounds": [{"tag": "x", "protocol": "socks5", "port": 1080}]})
    ib = normalised["inbounds"][0]
    assert ib["protocols"] == ["socks5"] and ib["port_count"] == 100


def test_studio_apply_prunes_removed_inbound(tmp_path) -> None:
    driver, backend = _driver(str(tmp_path))

    async def main() -> None:
        await driver.create_account(_account())
        await driver.apply_studio_document({"inbounds": []})
        state = backend.state_on_disk()
        assert state["accounts"]["7.alice.http"]["tags"] == {}

    run(main())


# ---------------------------------------------------------------------- #
# delivery                                                                #
# ---------------------------------------------------------------------- #

def test_delivery_links_and_fields(tmp_path) -> None:
    driver, _ = _driver(str(tmp_path))

    async def main() -> None:
        account = _account()
        await driver.create_account(account)
        profile = await driver.describe_delivery(
            account, DeliveryContext(public_host="vpn.example.test"))
        profile.validate_shape()
        section = profile.sections[0]
        links = [a.content for a in section.artifacts if a.kind == "link"]
        assert "http://alice:s3cret-pw@vpn.example.test:31000" in links
        assert "socks5://alice:s3cret-pw@vpn.example.test:31000" in links
        fields = next(a for a in section.artifacts if a.kind == "fields")
        plain = next(f for f in fields.fields if f.key == "plain")
        assert plain.value == "vpn.example.test:31000:alice:s3cret-pw"
        config = await driver.build_client_config(account)
        assert config.payload["plain"] == \
            "vpn.example.test:31000:alice:s3cret-pw"
        assert config.payload["links"]["socks5"].startswith("socks5://alice:")

    run(main())


def test_delivery_requires_provisioning(tmp_path) -> None:
    driver, _ = _driver(str(tmp_path))
    account = UserAccount(user_id=7, username="alice",
                          account_id="7.alice.http", protocol="http",
                          settings={"password": "s3cret-pw"})
    with pytest.raises(CoreError, match="not provisioned"):
        run(driver.build_client_config(account))
