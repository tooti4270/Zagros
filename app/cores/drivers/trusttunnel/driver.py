"""TrustTunnelDriver — TrustTunnel endpoint as a first-class panel core.

Real capabilities used:
  * **User management** = one ``[[client]]`` entry per account in each
    inbound's rendered ``credentials.toml``; config application is a full
    endpoint restart per inbound (the endpoint has no hot apply).
  * **Enforcement is the render**: only enabled accounts are written, so
    suspend = entry removed + restart, resume = restored. Quota/expiry
    cuts ride the same pipeline.
  * **USAGE_ACCOUNTING** = the endpoint's loopback ``GET /clients``
    per-user cumulative counters (directions empirically swapped in
    v1.3.1 — see the backend module), folded through the shared
    DeltaTracker, counted exactly once per (inbound, account).
  * **ONLINE_TRACKING (honest, partial)**: the same rows carry per-user
    ``sessions`` counts, so a session-count DeviceSession is reported —
    but the account row's ``ip`` is null while sessions are live, so no
    source IP is ever attached or fabricated.

Honestly NOT claimed:
  * Per-user IP limits / IP attribution — impossible on the v1.3.1
    /clients surface (see backend docstring).
  * HOT_RELOAD, native speed limits — the endpoint exposes neither a
    hot-apply path nor a per-user bandwidth cap.
  * TLS is mandatory upstream: a self-signed cert is generated per
    inbound (persisted, regenerated only on hostname change) and pinned
    as raw DER inside each user's tt:// link, so official clients trust
    exactly the cert the endpoint serves.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.cores.base import BaseCoreDriver
from app.cores.exceptions import CoreError
from app.cores.stats import DeltaTracker
from app.cores.types import (
    Capability,
    ClientConfig,
    CoreFeatureCapability,
    CoreMetadata,
    CoreState,
    CoreStatus,
    DeviceSession,
    FeatureAvailability,
    HealthStatus,
    ListenerClaim,
    UsageRecord,
    UserAccount,
)
from app.cores.drivers.trusttunnel.backend import (
    TT_VERSION,
    LocalTrustTunnelBackend,
    build_trusttunnel_link,
    resolve_hostname,
)

logger = logging.getLogger("zagros.cores.drivers.trusttunnel")

DEFAULT_INBOUNDS: list[dict[str, Any]] = [
    {"tag": "trusttunnel-443", "protocol": "trusttunnel",
     "listen": "0.0.0.0", "port": 443, "hostname": "",
     "transport": "tcp", "security": "none"},
]


class TrustTunnelDriver(BaseCoreDriver):
    """Driver for the upstream TrustTunnel endpoint daemon."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="trusttunnel",
        name="TrustTunnel",
        description=(
            "TrustTunnel endpoint (AdGuard TrustTunnel, Apache-2.0): "
            "per-user credentials rendered into per-inbound endpoint "
            "TOML configs, TLS with a pinned self-signed cert, per-user "
            "traffic accounting from the endpoint's /clients metrics, "
            "tt:// deep links for the official client."
        ),
        protocols=["trusttunnel"],
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.ONLINE_TRACKING,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.KEY_ROTATION,
            Capability.UDP_SUPPORT,
        },
        feature_capabilities={
            "inbound": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="Multi-inbound TrustTunnel listeners (HTTP/1, HTTP/2, QUIC on one port)",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="TrustTunnel is a server-only core in this panel",
            ),
            "online_tracking": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="Session counts per account from /clients; source IPs are not attributable in v1.3.1 and are never fabricated",
            ),
        },
        config_schema={
            "type": "object",
            "properties": {
                "work_dir": {"type": "string"},
                "executable_path": {"type": "string"},
                "advertise_host": {"type": "string"},
                "release_version": {"type": "string"},
                "inbounds": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["tag", "protocol", "listen", "port"],
                        "properties": {
                            "tag": {"type": "string", "minLength": 1},
                            "protocol": {"type": "string",
                                         "enum": ["trusttunnel"]},
                            "listen": {"type": "string"},
                            "port": {"type": "integer",
                                     "minimum": 1, "maximum": 65535},
                            "hostname": {"type": "string"},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/trusttunnel",
            "advertise_host": "",
            "release_version": TT_VERSION,
            "inbounds": [dict(ib) for ib in DEFAULT_INBOUNDS],
        },
        driver_version="1.0.0",
        homepage="https://github.com/TrustTunnel/TrustTunnel",
        release_repo="TrustTunnel/TrustTunnel",
        studio_inbounds_path="/inbounds",
        stop_when_no_inbounds=True,
    )

    def __init__(self, settings: dict[str, Any] | None = None,
                 backend: Any | None = None):
        super().__init__(settings)
        self._backend = backend or LocalTrustTunnelBackend(self.settings)
        self._usage = DeltaTracker()

    # ------------------------------------------------------------------ #
    def _inbounds(self) -> list[dict[str, Any]]:
        return [ib for ib in (self.settings.get("inbounds") or [])
                if ib.get("port")]

    def normalize_studio_document(self, document: dict[str, Any]) -> dict:
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") == "trusttunnel":
                ib["port"] = int(ib.get("port") or 0)
                ib["listen"] = str(ib.get("listen") or "0.0.0.0")
        return document

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        ports: set[int] = set()
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") != "trusttunnel":
                continue
            try:
                port = int(ib.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if not 1 <= port <= 65535:
                errors.append(f"inbound '{ib.get('tag')}' has an invalid port")
            elif port in ports:
                errors.append(
                    f"port {port} is used by more than one TrustTunnel inbound")
            else:
                ports.add(port)
            host = str(ib.get("hostname") or "").strip()
            if host:
                import ipaddress
                try:
                    ipaddress.ip_address(host)
                    errors.append(
                        f"inbound '{ib.get('tag')}': hostname must be a DNS "
                        "name, not an IP literal (an IP can never be a TLS SNI)")
                except ValueError:
                    pass
        return errors

    def export_config_document(self) -> dict[str, Any]:
        return {"inbounds": [
            {"tag": ib.get("tag") or f"trusttunnel-{ib['port']}",
             "protocol": "trusttunnel",
             "listen": ib.get("listen") or "0.0.0.0",
             "port": int(ib["port"]),
             "hostname": str(ib.get("hostname") or "")}
            for ib in self._inbounds()]}

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.normalize_studio_document(document)
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        self.settings["inbounds"] = [
            dict(ib) for ib in (document or {}).get("inbounds") or []
            if str(ib.get("protocol") or "") == "trusttunnel"]
        if not self._inbounds():
            await asyncio.to_thread(self._backend.stop)
            return
        self._write_current()
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.reload)

    # ------------------------------------------------------------------ #
    # accounts (same store/render discipline as the mieru core)
    # ------------------------------------------------------------------ #
    def _persisted_accounts(self) -> list[dict[str, str]]:
        return [{"account_id": aid, "password": a.get("password", "")}
                for aid, a in sorted(self._backend.accounts_on_disk().items())
                if a.get("enabled", True)]

    @staticmethod
    def _ensure_password(account: UserAccount) -> str:
        password = str(account.settings.get("password") or "")
        if not password:
            password = secrets.token_urlsafe(18)
            account.settings["password"] = password
        return password

    def _store_upsert(self, account: UserAccount) -> None:
        store = self._backend.accounts_on_disk()
        store[account.account_id] = {
            "password": self._ensure_password(account),
            "enabled": bool(account.enabled),
        }
        self._backend.save_accounts(store)

    def _store_remove(self, account_id: str) -> None:
        store = self._backend.accounts_on_disk()
        if store.pop(account_id, None) is not None:
            self._backend.save_accounts(store)

    def _write_current(self) -> None:
        self._backend.write_config(self._inbounds(), self._persisted_accounts())

    async def _apply(self) -> None:
        self._write_current()
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.reload)

    async def create_account(self, account: UserAccount) -> None:
        self._ensure_password(account)
        self._store_upsert(account)
        await self._apply()

    async def update_account(self, account: UserAccount) -> None:
        await self.create_account(account)

    async def delete_account(self, account_id: str) -> None:
        self._store_remove(account_id)
        self._usage.forget(account_id)
        await self._apply()

    async def suspend_account(self, account_id: str) -> None:
        store = self._backend.accounts_on_disk()
        if account_id in store:
            store[account_id]["enabled"] = False
            self._backend.save_accounts(store)
        await self._apply()

    async def resume_account(self, account: UserAccount) -> None:
        await self.create_account(account)

    async def rotate_credentials(self, account: UserAccount) -> UserAccount:
        account.settings["password"] = secrets.token_urlsafe(18)
        await self.create_account(account)
        return account

    async def sync_accounts(self, accounts: list[UserAccount]) -> None:
        store: dict[str, dict[str, Any]] = {}
        for account in accounts:
            store[account.account_id] = {
                "password": self._ensure_password(account),
                "enabled": bool(account.enabled),
            }
        self._backend.save_accounts(store)
        await self._apply()

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    async def install(self) -> None:
        install = getattr(self._backend, "install_binary", None)
        if callable(install):
            await asyncio.to_thread(install)
        self._backend._ensure_dir()
        if not self._inbounds():
            self.settings["inbounds"] = [dict(ib) for ib in DEFAULT_INBOUNDS]

    async def update(self, version: str | None = None) -> str:
        install = getattr(self._backend, "install_binary", None)
        if not callable(install):
            raise CoreError("trusttunnel backend cannot self-install")
        return str(await asyncio.to_thread(install, version))

    async def uninstall(self, purge: bool = False) -> None:
        await self.stop()
        if purge:
            import shutil
            shutil.rmtree(self._backend.work_dir, ignore_errors=True)

    async def start(self) -> None:
        if not self._inbounds():
            raise CoreError("TrustTunnel core has no inbound — create one first")
        self._write_current()
        await asyncio.to_thread(self._backend.start)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        version = await self.version()
        return CoreStatus(
            core_id="trusttunnel",
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=HealthStatus.HEALTHY if running else HealthStatus.UNKNOWN,
            core_version=version.version,
            version_reason=version.reason,
            message=None if self._inbounds() else "no inbound configured yet",
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    async def listener_claims(self) -> list[ListenerClaim]:
        # one port serves HTTP/1+HTTP/2 over TCP and QUIC over UDP
        claims: list[ListenerClaim] = []
        for ib in self._inbounds():
            for transport in ("tcp", "udp"):
                claims.append(ListenerClaim(
                    core_id="trusttunnel", protocol="trusttunnel",
                    transport=transport,
                    address=ib.get("listen") or "0.0.0.0",
                    port=int(ib["port"]),
                    label=ib.get("tag") or f"trusttunnel-{ib['port']}"))
        return claims

    # ------------------------------------------------------------------ #
    # usage + online (per (inbound, account); see module docstring)
    # ------------------------------------------------------------------ #
    async def _fetch_all(self) -> dict[str, tuple[dict, dict]]:
        out: dict[str, tuple[dict, dict]] = {}
        for ib in self._inbounds():
            tag = str(ib.get("tag") or f"trusttunnel-{ib['port']}")
            try:
                out[tag] = await asyncio.to_thread(
                    self._backend.fetch_clients, tag)
            except CoreError:
                continue
        return out

    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        records: list[UsageRecord] = []
        wanted = set(account_ids) if account_ids is not None else None
        for tag, (counters, _sessions) in (await self._fetch_all()).items():
            for account_id in sorted(counters):
                if wanted is not None and account_id not in wanted:
                    continue
                up, down = counters[account_id]
                d_up, d_down = self._usage.observe((tag, account_id), up, down)
                if d_up or d_down:
                    records.append(UsageRecord(
                        core_id="trusttunnel", account_id=account_id,
                        uplink_bytes=d_up, downlink_bytes=d_down))
        return records

    async def get_online_devices(
        self, account_ids: list[str] | None = None,
    ) -> list[DeviceSession]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        sessions_out: list[DeviceSession] = []
        wanted = set(account_ids) if account_ids is not None else None
        for _tag, (_counters, sessions) in (await self._fetch_all()).items():
            for account_id in sorted(sessions):
                if wanted is not None and account_id not in wanted:
                    continue
                count = int(sessions[account_id])
                if count > 0:
                    sessions_out.append(DeviceSession(
                        core_id="trusttunnel", account_id=account_id, ip=None,
                        metadata={"sessions": count}))
        return sessions_out

    # ------------------------------------------------------------------ #
    # client config — tt:// deep link pinning the inbound's cert DER
    # ------------------------------------------------------------------ #
    def _link_for(self, account: UserAccount, inbound: dict[str, Any],
                  server: str) -> str:
        tag = str(inbound.get("tag") or f"trusttunnel-{inbound['port']}")
        hostname = resolve_hostname(
            inbound, str(self.settings.get("advertise_host") or ""))
        # materialise (or reuse) the persisted cert so the pinned DER is
        # exactly the cert the endpoint serves
        self._backend.ensure_cert(tag, hostname)
        cert_der = self._backend.cert_der(tag)
        address = f"{server}:{int(inbound['port'])}"
        return build_trusttunnel_link(
            hostname, address, account.account_id,
            self._ensure_password(account), cert_der,
            name=tag)

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
        context: Any | None = None,
    ) -> ClientConfig:
        from app.cores.delivery import resolve_delivery_host

        inbounds = self._inbounds()
        if not inbounds:
            raise CoreError(
                "TrustTunnel core has no inbound to build a config for")
        inbound = inbounds[0]
        tags = account.settings.get("inbound_tags") or []
        for ib in inbounds:
            if (ib.get("tag") or f"trusttunnel-{ib['port']}") in tags:
                inbound = ib
                break
        server = resolve_delivery_host(
            self.settings.get("advertise_host"), context, inbound.get("listen"),
            allow_loopback=False)
        if not server:
            raise CoreError(
                "TrustTunnel client config requires settings.advertise_host")
        return ClientConfig(
            core_id="trusttunnel", protocol="trusttunnel",
            engine="trusttunnel",
            payload={"format": "share-url",
                     "url": self._link_for(account, inbound, server),
                     "server": server, "port": int(inbound["port"]),
                     "username": account.account_id,
                     "password": str(account.settings.get("password") or "")},
            display_name="TrustTunnel",
            inbound_tag=str(inbound.get("tag") or
                            f"trusttunnel-{inbound['port']}"),
        )

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None,
    ) -> list[ClientConfig]:
        from app.cores.delivery import resolve_delivery_host

        items: list[ClientConfig] = []
        for ib in self._inbounds():
            server = resolve_delivery_host(
                self.settings.get("advertise_host"), None, ib.get("listen"),
                allow_loopback=False)
            if not server:
                raise CoreError(
                    "TrustTunnel client config requires settings.advertise_host")
            items.append(ClientConfig(
                core_id="trusttunnel", protocol="trusttunnel",
                engine="trusttunnel",
                payload={"format": "share-url",
                         "url": self._link_for(account, ib, server),
                         "server": server, "port": int(ib["port"]),
                         "username": account.account_id,
                         "password": str(account.settings.get("password") or "")},
                display_name="TrustTunnel",
                inbound_tag=str(ib.get("tag") or f"trusttunnel-{ib['port']}")))
        return items
