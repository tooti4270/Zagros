"""MieruDriver — Mieru (mita server) as a first-class panel core.

Real capabilities used:
  * **User management** = one entry per account in each inbound's rendered
    mita ``config.json``; config application is a full daemon restart per
    inbound (upstream's apply/reload path is not reliable; a restart is).
  * **Enforcement is the render**: only enabled accounts are written, so
    suspend = entry removed + restart (auth denied), resume = restored.
    Quota/expiry cuts ride the same pipeline (the service layer suspends
    the account, the driver removes it from the render).
  * **USAGE_ACCOUNTING** = ``mita get metrics`` cumulative per-user
    Upload/DownloadBytes counters per inbound, folded through the shared
    DeltaTracker — counted exactly once per (inbound, account) pair, and
    restart-safe via the recorder-persisted baselines. NOTE the honest
    model: a user provisioned on TWO mieru inbounds has two independent
    daemon counters; each inbound's delta is a distinct byte stream, so
    summing them is correct, never a double count.

Honestly NOT claimed (documented, no simulation):
  * ONLINE_TRACKING / per-user IP limits — ``mita get connections``
    lists live sessions by remote address with NO account attribution,
    and the metrics carry counters with no addresses; no mita surface
    ties a session to an account.
  * HOT_RELOAD — config changes restart the daemon (see above).
  * Speed limits — mita exposes no per-user bandwidth cap; the panel's
    generic pipeline has no honest per-user shaper for this daemon, so
    none is claimed.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote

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
    FeatureAvailability,
    HealthStatus,
    ListenerClaim,
    UsageRecord,
    UserAccount,
)
from app.cores.drivers.mieru.backend import (
    MITA_VERSION,
    LocalMieruBackend,
    transport_protocols,
)

logger = logging.getLogger("zagros.cores.drivers.mieru")

DEFAULT_INBOUNDS: list[dict[str, Any]] = [
    {"tag": "mieru-12012", "protocol": "mieru", "listen": "0.0.0.0",
     "port": 12012, "transport": "tcp+udp", "security": "none"},
]


class MieruDriver(BaseCoreDriver):
    """Driver for the upstream mita server daemon (Mieru protocol)."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="mieru",
        name="Mieru",
        description=(
            "Mieru proxy (upstream mita server daemon, GPL-3.0): per-user "
            "accounts rendered into per-inbound mita configs, per-user "
            "traffic accounting from mita's own metrics, mierus:// "
            "subscription links for the official client."
        ),
        protocols=["mieru"],
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.KEY_ROTATION,
            Capability.UDP_SUPPORT,
        },
        feature_capabilities={
            "inbound": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="Multi-inbound Mieru listeners (TCP, UDP or TCP+UDP per inbound)",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="Mieru is a server-only core in this panel; no outbound translation",
            ),
            "online_tracking": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="mita exposes no per-account live-session attribution",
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
                            "protocol": {"type": "string", "enum": ["mieru"]},
                            "listen": {"type": "string"},
                            "port": {"type": "integer",
                                     "minimum": 1, "maximum": 65535},
                            "transport": {"type": "string",
                                          "enum": ["tcp", "udp", "tcp+udp"]},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/mieru",
            "advertise_host": "",
            "release_version": MITA_VERSION,
            "inbounds": [dict(ib) for ib in DEFAULT_INBOUNDS],
        },
        driver_version="1.0.0",
        homepage="https://github.com/enfein/mieru",
        release_repo="enfein/mieru",
        studio_inbounds_path="/inbounds",
        stop_when_no_inbounds=True,
    )

    def __init__(self, settings: dict[str, Any] | None = None,
                 backend: Any | None = None):
        super().__init__(settings)
        self._backend = backend or LocalMieruBackend(self.settings)
        self._usage = DeltaTracker()
        # Fingerprint of the render last applied to the running daemon;
        # None = unknown (fresh driver instance) -> next apply reloads.
        self._applied_fingerprint: str | None = None

    # ------------------------------------------------------------------ #
    # studio inbounds
    # ------------------------------------------------------------------ #
    def _inbounds(self) -> list[dict[str, Any]]:
        return [ib for ib in (self.settings.get("inbounds") or [])
                if ib.get("port")]

    def normalize_studio_document(self, document: dict[str, Any]) -> dict:
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") == "mieru":
                ib["port"] = int(ib.get("port") or 0)
                ib["listen"] = str(ib.get("listen") or "0.0.0.0")
                ib["transport"] = str(ib.get("transport") or "tcp").lower()
        return document

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        seen: set[tuple[int, str]] = set()
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") != "mieru":
                continue
            try:
                port = int(ib.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if not 1 <= port <= 65535:
                errors.append(f"inbound '{ib.get('tag')}' has an invalid port")
                continue
            for proto in transport_protocols(ib.get("transport")):
                key = (port, proto)
                if key in seen:
                    errors.append(
                        f"port {port}/{proto} is used by more than one Mieru inbound")
                seen.add(key)
            if str(ib.get("transport") or "tcp").lower() not in (
                    "tcp", "udp", "tcp+udp"):
                errors.append(
                    f"inbound '{ib.get('tag')}' has an invalid transport "
                    "(expected tcp, udp or tcp+udp)")
        return errors

    def export_config_document(self) -> dict[str, Any]:
        return {"inbounds": [
            {"tag": ib.get("tag") or f"mieru-{ib['port']}",
             "protocol": "mieru", "listen": ib.get("listen") or "0.0.0.0",
             "port": int(ib["port"]),
             "transport": str(ib.get("transport") or "tcp")}
            for ib in self._inbounds()]}

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.normalize_studio_document(document)
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        self.settings["inbounds"] = [
            dict(ib) for ib in (document or {}).get("inbounds") or []
            if str(ib.get("protocol") or "") == "mieru"]
        if not self._inbounds():
            await asyncio.to_thread(self._backend.stop)
            return
        self._write_current()
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.reload)

    # ------------------------------------------------------------------ #
    # accounts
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

    def _write_current(self) -> Any:
        return self._backend.write_config(
            self._inbounds(), self._persisted_accounts())

    @staticmethod
    def _fingerprint(rendered: Any) -> str:
        import hashlib
        return hashlib.sha256(repr(rendered).encode()).hexdigest()

    async def _apply(self) -> None:
        rendered = self._write_current()
        fingerprint = self._fingerprint(rendered)
        if await asyncio.to_thread(self._backend.is_running):
            # Reload (daemon restart) only when the render actually
            # changed or this driver instance has not applied yet —
            # delivery calls _apply on every subscription fetch and
            # must not restart mita each time.
            if fingerprint != self._applied_fingerprint:
                await asyncio.to_thread(self._backend.reload)
            self._applied_fingerprint = fingerprint

    async def _provision_for_delivery(self, account: UserAccount) -> None:
        """Guarantee the delivered link authenticates against mita.

        _link_for mints a password into account.settings when none is
        present; without provisioning that password exists only in the
        link, never in mita's accounts store/render, so the handshake
        is rejected. Provision BEFORE minting the link: adopt the
        stored password when the account carries none (never rotate
        silently), upsert the store entry when it differs, and apply
        the render to the daemon.
        """
        store = self._backend.accounts_on_disk()
        existing = store.get(account.account_id) or {}
        if not str(account.settings.get("password") or "") and existing.get("password"):
            account.settings["password"] = str(existing["password"])
        desired = {"password": self._ensure_password(account),
                   "enabled": bool(account.enabled)}
        if existing != desired:
            store[account.account_id] = desired
            self._backend.save_accounts(store)
        await self._apply()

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
            raise CoreError("mieru backend cannot self-install")
        tag = await asyncio.to_thread(install, version)
        return str(tag)

    async def uninstall(self, purge: bool = False) -> None:
        await self.stop()
        if purge:
            import shutil
            shutil.rmtree(self._backend.work_dir, ignore_errors=True)

    async def start(self) -> None:
        if not self._inbounds():
            raise CoreError("Mieru core has no inbound — create one first")
        rendered = self._write_current()
        await asyncio.to_thread(self._backend.start)
        self._applied_fingerprint = self._fingerprint(rendered)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        version = await self.version()
        return CoreStatus(
            core_id="mieru",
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
        claims: list[ListenerClaim] = []
        for ib in self._inbounds():
            for proto in transport_protocols(ib.get("transport")):
                claims.append(ListenerClaim(
                    core_id="mieru", protocol="mieru",
                    transport=proto.lower(),
                    address=ib.get("listen") or "0.0.0.0",
                    port=int(ib["port"]),
                    label=ib.get("tag") or f"mieru-{ib['port']}"))
        return claims

    # ------------------------------------------------------------------ #
    # usage — per (inbound, account) cumulative counters → DeltaTracker.
    # The tracker key includes the inbound tag: the same account on two
    # inbounds is two independent daemon counters (distinct byte streams).
    # ------------------------------------------------------------------ #
    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        records: list[UsageRecord] = []
        wanted = set(account_ids) if account_ids is not None else None
        for ib in self._inbounds():
            tag = str(ib.get("tag") or f"mieru-{ib['port']}")
            try:
                counters = await asyncio.to_thread(
                    self._backend.fetch_metrics, tag)
            except CoreError:
                continue
            for account_id in sorted(counters):
                if wanted is not None and account_id not in wanted:
                    continue
                up, down = counters[account_id]
                d_up, d_down = self._usage.observe((tag, account_id), up, down)
                if d_up or d_down:
                    records.append(UsageRecord(
                        core_id="mieru", account_id=account_id,
                        uplink_bytes=d_up, downlink_bytes=d_down))
        return records

    # ------------------------------------------------------------------ #
    # client config — mierus:// link (official mieru client profile form,
    # as decoded by `mieru explain config` against mita 3.40.0 upstream).
    # ------------------------------------------------------------------ #
    def _link_for(self, account: UserAccount, inbound: dict[str, Any],
                  server: str) -> str:
        password = self._ensure_password(account)
        # Prefer UDP in the link: mieru-over-TCP collapses on lossy
        # paths (head-of-line retransmits); server binds both.
        _protos = transport_protocols(inbound.get("transport"))
        proto = "UDP" if "UDP" in _protos else _protos[0]
        userinfo = f"{quote(account.account_id, safe='')}:{quote(password, safe='')}"
        return (f"mierus://{userinfo}@{server}?port={int(inbound['port'])}"
                f"&protocol={proto}&profile=default"
                f"#{quote(str(inbound.get('tag') or 'Mieru'), safe='')}")

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
        context: Any | None = None,
    ) -> ClientConfig:
        from app.cores.delivery import resolve_delivery_host

        inbounds = self._inbounds()
        if not inbounds:
            raise CoreError("Mieru core has no inbound to build a config for")
        inbound = inbounds[0]
        tags = account.settings.get("inbound_tags") or []
        for ib in inbounds:
            if (ib.get("tag") or f"mieru-{ib['port']}") in tags:
                inbound = ib
                break
        server = resolve_delivery_host(
            self.settings.get("advertise_host"), context, inbound.get("listen"))
        if not server:
            raise CoreError("Mieru client config requires settings.advertise_host")
        await self._provision_for_delivery(account)
        return ClientConfig(
            core_id="mieru", protocol="mieru", engine="mieru",
            payload={"format": "share-url",
                     "url": self._link_for(account, inbound, server),
                     "server": server, "port": int(inbound["port"]),
                     "username": account.account_id,
                     "password": str(account.settings.get("password") or "")},
            display_name="Mieru",
            inbound_tag=str(inbound.get("tag") or f"mieru-{inbound['port']}"),
        )

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None,
    ) -> list[ClientConfig]:
        from app.cores.delivery import resolve_delivery_host

        await self._provision_for_delivery(account)
        items: list[ClientConfig] = []
        for ib in self._inbounds():
            server = resolve_delivery_host(
                self.settings.get("advertise_host"), None, ib.get("listen"))
            if not server:
                raise CoreError(
                    "Mieru client config requires settings.advertise_host")
            items.append(ClientConfig(
                core_id="mieru", protocol="mieru", engine="mieru",
                payload={"format": "share-url",
                         "url": self._link_for(account, ib, server),
                         "server": server, "port": int(ib["port"]),
                         "username": account.account_id,
                         "password": str(account.settings.get("password") or "")},
                display_name="Mieru",
                inbound_tag=str(ib.get("tag") or f"mieru-{ib['port']}")))
        return items
