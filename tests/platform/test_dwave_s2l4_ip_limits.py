"""Bug hunt §2 L4: when monitoring persistence (publish_poll)
failed, every IP's "first seen" silently fell back to `now`, so the
keep-earliest-ip_limit choice degraded to sorting by IP string —
the banned "overflow" address could be the user's legitimate first
IP. On persistence failure, rows without evidence-based ordering
(no persisted first-seen, no connect time) are now SKIPPED for
banning instead of guessed. (The shared-IP collateral itself —
nftables sets key on source IP — is accepted design, documented in
the module docstring.)
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.cores.base import BaseCoreDriver
from app.cores.devices import InMemoryDeviceStore
from app.cores.types import (
    Capability, CoreMetadata, CoreStatus, CoreState, DeviceSession,
    HealthStatus, ListenerClaim,
)
from app.persistence.base import Base, create_session_factory
from app.persistence.models import IPBanModel, UserModel
from app.platform import ip_limits, monitoring


class Driver(BaseCoreDriver):
    metadata = CoreMetadata(
        id="fake-ipl4", name="fake", protocols=["fake"],
        capabilities={Capability.ONLINE_TRACKING},
    )

    def __init__(self):
        super().__init__({})
        self.sessions = [DeviceSession(core_id="fake-ipl4", account_id="acct",
                                       ip="198.51.100.1")]
        self.closed: list[str] = []

    async def start(self): pass
    async def stop(self): pass
    async def create_account(self, account): pass
    async def update_account(self, account): pass
    async def delete_account(self, account_id): pass
    async def build_client_config(self, account): raise NotImplementedError

    async def status(self):
        return CoreStatus(core_id="fake-ipl4", state=CoreState.RUNNING,
                          health=HealthStatus.HEALTHY)

    async def get_online_devices(self, account_ids=None):
        return list(self.sessions)

    async def listener_claims(self):
        return [ListenerClaim(core_id="fake-ipl4", protocol="fake",
                              transport="tcp", port=2443, label="vpn")]

    async def terminate_source_ip(self, ip):
        self.closed.append(ip)
        return 1


class Users:
    def account_owners(self):
        return {("fake-ipl4", "acct"): 1}

    def get_user_by_username(self, username):
        return None


class Manager:
    def __init__(self, driver): self.driver = driver
    def list_cores(self): return ["fake-ipl4"]
    def is_enabled(self, core_id): return True
    def get(self, core_id): return self.driver


async def _zero(): return 0
async def _noop(*args, **kwargs): return None


@pytest.fixture()
def runtime(tmp_path, monkeypatch):
    from types import SimpleNamespace

    sf = create_session_factory(f"sqlite:///{tmp_path / 'platform.db'}")
    Base.metadata.create_all(sf.kw["bind"])
    with sf() as s:
        s.add(UserModel(id=1, username="alice", status="active", ip_limit=1,
                        device_limit=1))
        s.commit()
    driver = Driver()
    rt = SimpleNamespace(session_factory=sf, users=Users(),
                         core_manager=Manager(driver),
                         devices=InMemoryDeviceStore())
    monkeypatch.setattr(ip_limits, "apply_firewall", lambda *a, **k: True)
    monkeypatch.setattr(ip_limits, "_push_node_bans", lambda *a, **k: _zero())
    from app.platform import device_limits
    monkeypatch.setattr(device_limits, "publish_online_snapshot", _noop)
    ip_limits._LAST_RUN = 0
    return rt, driver


@pytest.mark.asyncio
async def test_no_ban_on_guessed_order_when_monitoring_persistence_fails(
        runtime, monkeypatch):
    rt, driver = runtime
    first = await ip_limits.run_once(rt, force=True)
    assert first["banned"] == 0

    async def broken_publish(*args, **kwargs):
        raise RuntimeError("monitoring store unavailable")

    monkeypatch.setattr(monitoring, "publish_poll", broken_publish)
    # second IP appears while persistence is down; neither session
    # carries a connect time, so NO first-seen order can be proven
    driver.sessions.append(DeviceSession(
        core_id="fake-ipl4", account_id="acct", ip="198.51.100.2"))
    result = await ip_limits.run_once(rt, force=True)
    assert result["banned"] == 0
    with rt.session_factory() as s:
        assert s.execute(select(IPBanModel)).all() == []
    assert driver.closed == []
