"""TelegramWebDriver — Telegram WEB proxy (telemt) as a panel core.

The WEB proxy type (Telegram Desktop 7.1+, newer mobile builds) carries
MTProxy streams inside HTTPS/WebSocket to a public hostname on fixed
TCP 443. Delivery is a ``tg://webproxy?server=<hostname>&secret=<dd…>``
link (upstream ``https://t.me/webproxy`` is not recognised by t.me, so
only the tg:// form is delivered — documented, not simulated).

Real capabilities used:
  * **User management** = one telemt access user + one WEB profile per
    enabled account per inbound (vhost), applied by control-API
    generation reload — live sessions of other users never drop.
  * **Per-user ad tag** = telemt ``[access.user_ad_tags]`` (middle-proxy
    transport engages only when a tag exists).
  * **USAGE_ACCOUNTING** = Prometheus per-user octet counters fed
    through the shared DeltaTracker — restart-safe, exactly once.
  * **ONLINE_TRACKING** = ``telemt_user_connections_current`` gauge
    (unique users with live logical streams, never raw HTTP conns).
  * **Suspend** = control-API disable first (closes the user's live
    WEB sessions immediately — config reload alone does not), then
    re-render without the account; resume re-renders + reloads.
  * **TLS** = HAProxy terminator on 443 with the panel cert store's
    certificate; ACME renewal is picked up by mtime watch + seamless
    reload (see backend).

Honestly NOT claimed:
  * Node targets — v1 is panel-server only: the public hostname, its
    certificate and port 443 must live where the core runs, and the
    node agent has no cert-store/443-terminator contract yet.
  * DEVICE_DETECTION / per-user IP list — the WEB handshake carries no
    device identity; telemt exposes unique-IP counts, not addresses.
  * Speed limits — telemt has rate-limit knobs, but no honest per-user
    panel mapping is wired yet; none is claimed.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import secrets
import socket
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
from app.cores.drivers.telegram_web.backend import (
    _CARRIERS,
    _HOST_RE,
    _SECRET_RE,
    TELEMT_VERSION,
    LocalTelemtBackend,
)

logger = logging.getLogger("zagros.cores.drivers.telegram_web")

_METRIC_RE = re.compile(
    r'^telemt_user_(octets_from_client_total|octets_to_client_total|'
    r'connections_current)\{user="([^"]+)"\}\s+(\d+(?:\.\d+)?)')
_TAG_RE = re.compile(r"^[0-9a-fA-F]{32}$")


class TelegramWebDriver(BaseCoreDriver):
    """Driver for the upstream telemt WEB-proxy daemon."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="telegram-web",
        name="Telegram WEB",
        description=(
            "Telegram WEB proxy (upstream telemt daemon): MTProxy streams "
            "inside HTTPS/WebSocket on a public hostname:443, per-user "
            "secret and ad tag, tg://webproxy subscription links, "
            "Prometheus traffic accounting, live-session suspend."
        ),
        protocols=["web"],
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.ONLINE_TRACKING,
            Capability.HOT_RELOAD,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.KEY_ROTATION,
        },
        feature_capabilities={
            "inbound": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="WEB vhost inbounds on a public hostname, fixed "
                       "TCP 443 (panel server only in v1)",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="Telegram WEB outbound is not implemented",
            ),
        },
        config_schema={
            "type": "object",
            "properties": {
                "work_dir": {"type": "string"},
                "executable_path": {"type": "string"},
                "advertise_host": {"type": "string"},
                "release_version": {"type": "string"},
                "web_port": {"type": "integer", "minimum": 1,
                             "maximum": 65535},
                "api_port": {"type": "integer", "minimum": 1,
                             "maximum": 65535},
                "metrics_port": {"type": "integer", "minimum": 1,
                                 "maximum": 65535},
                "cert_store_dir": {"type": "string"},
                "inbounds": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["tag", "protocol", "port", "hostname"],
                        "properties": {
                            "tag": {"type": "string", "minLength": 1},
                            "protocol": {"type": "string", "enum": ["web"]},
                            "listen": {"type": "string"},
                            "port": {"type": "integer", "minimum": 1,
                                     "maximum": 65535},
                            "hostname": {"type": "string", "minLength": 1},
                            "carrier": {"type": "string",
                                        "enum": list(_CARRIERS)},
                            "secret_mode": {"type": "string",
                                            "enum": ["dd", "plain"]},
                            "public_ip": {"type": "string"},
                            "cert_name": {"type": "string"},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/telegram-web",
            "advertise_host": "",
            "release_version": TELEMT_VERSION,
            "web_port": 18080,
            "api_port": 23457,
            "metrics_port": 23458,
            "cert_store_dir": "/var/lib/zagros/certs",
            # No default inbound: a WEB inbound is meaningless without
            # the operator's own domain + certificate, and seeding a
            # fake hostname would be a decorative core. The Persian
            # guide walks the operator through creating the first one.
            "inbounds": [],
        },
        driver_version="1.0.0",
        homepage="https://github.com/telemt/telemt",
        release_repo="telemt/telemt",
        studio_inbounds_path="/inbounds",
        studio_max_inbounds=8,
        security_class=None,
        stop_when_no_inbounds=True,
    )

    def __init__(self, settings: dict[str, Any] | None = None,
                 backend: Any | None = None):
        super().__init__(settings)
        self._backend = backend or LocalTelemtBackend(self.settings)
        self._usage = DeltaTracker()

    # ------------------------------------------------------------------ #
    # studio inbounds
    # ------------------------------------------------------------------ #
    def _inbounds(self) -> list[dict[str, Any]]:
        return [ib for ib in (self.settings.get("inbounds") or [])
                if ib.get("hostname")]

    def normalize_studio_document(self, document: dict[str, Any]) -> dict:
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") == "web":
                # WEB is fixed-port by protocol: the link carries no
                # port and clients always dial 443.
                ib["port"] = 443
                ib["listen"] = "0.0.0.0"
                ib["transport"] = "tcp"
                ib["hostname"] = str(ib.get("hostname") or "").strip().lower()
                ib["carrier"] = str(ib.get("carrier") or "https").lower()
                ib["secret_mode"] = str(
                    ib.get("secret_mode") or "dd").lower()
        return document

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        hosts: set[str] = set()
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") != "web":
                continue
            host = str(ib.get("hostname") or "").strip().lower()
            is_ip = True
            try:
                ipaddress.ip_address(host)
            except ValueError:
                is_ip = False
            if is_ip or not _HOST_RE.match(host) or not host.rsplit(
                    ".", 1)[-1].isalpha():
                errors.append(
                    f"inbound '{ib.get('tag')}' needs a public hostname "
                    f"(a domain you control, e.g. proxy.example.com) — "
                    f"got '{host or '(empty)'}'. Telegram WEB cannot work "
                    f"on a bare IP or self-signed certificate.")
            elif host in hosts:
                errors.append(
                    f"hostname {host} is used by more than one Telegram "
                    f"WEB inbound")
            else:
                hosts.add(host)
            carrier = str(ib.get("carrier") or "https").lower()
            if carrier not in _CARRIERS:
                errors.append(
                    f"inbound '{ib.get('tag')}' has an invalid carrier "
                    f"'{carrier}' (expected one of {', '.join(_CARRIERS)})")
            mode = str(ib.get("secret_mode") or "dd").lower()
            if mode not in ("dd", "plain"):
                errors.append(
                    f"inbound '{ib.get('tag')}' has an invalid secret "
                    f"mode '{mode}' (expected dd or plain; ee/FakeTLS is "
                    f"not accepted by Telegram WEB)")
            public_ip = str(ib.get("public_ip") or "").strip()
            if public_ip:
                try:
                    ipaddress.ip_address(public_ip)
                except ValueError:
                    errors.append(
                        f"inbound '{ib.get('tag')}' has an invalid public "
                        f"IP '{public_ip}'")
        return errors

    def export_config_document(self) -> dict[str, Any]:
        return {"inbounds": [
            {"tag": ib.get("tag") or "telegram-web-443",
             "protocol": "web", "listen": "0.0.0.0", "port": 443,
             "transport": "tcp",
             "hostname": str(ib.get("hostname") or ""),
             "carrier": str(ib.get("carrier") or "https"),
             "secret_mode": str(ib.get("secret_mode") or "dd"),
             "public_ip": str(ib.get("public_ip") or ""),
             "cert_name": str(ib.get("cert_name") or "")}
            for ib in self._inbounds()]}

    def _resolve_public_ips(self, inbounds: list[dict[str, Any]]) -> None:
        """telemt needs the concrete public IP of the hostname (it is
        part of the inner relay tuple). Operator value wins; otherwise
        resolve the hostname, then fall back to an IP advertise_host."""
        for ib in inbounds:
            if str(ib.get("public_ip") or "").strip():
                continue
            host = str(ib.get("hostname") or "")
            resolved = ""
            try:
                for family, *_rest, sockaddr in socket.getaddrinfo(
                        host, 443, proto=socket.IPPROTO_TCP):
                    if family == socket.AF_INET:
                        resolved = sockaddr[0]
                        break
            except OSError:
                resolved = ""
            if not resolved:
                adv = str(self.settings.get("advertise_host") or "").strip()
                try:
                    ipaddress.ip_address(adv)
                    resolved = adv
                except ValueError:
                    resolved = ""
            if not resolved:
                raise CoreError(
                    f"Telegram WEB inbound '{ib.get('tag')}': cannot "
                    f"determine the public IP of {host} — set the "
                    f"inbound's public IP field (the address the "
                    f"hostname's A record points to)")
            ib["public_ip"] = resolved

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.normalize_studio_document(document)
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        inbounds = [dict(ib) for ib in (document or {}).get("inbounds") or []
                    if str(ib.get("protocol") or "") == "web"]
        if inbounds:
            await asyncio.to_thread(self._resolve_public_ips, inbounds)
        self.settings["inbounds"] = inbounds
        if not inbounds:
            await asyncio.to_thread(self._backend.stop)
            return
        self._write_current()
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.reload)

    # ------------------------------------------------------------------ #
    # accounts
    # ------------------------------------------------------------------ #
    def _persisted_accounts(self) -> list[dict[str, str]]:
        return [{"account_id": aid, "secret": a.get("secret", ""),
                 "ad_tag": a.get("ad_tag", "")}
                for aid, a in sorted(self._backend.accounts_on_disk().items())
                if a.get("enabled", True) and _SECRET_RE.match(
                    str(a.get("secret") or ""))]

    @staticmethod
    def _ensure_secret(account: UserAccount) -> str:
        secret = str(account.settings.get("secret") or "")
        if not _SECRET_RE.match(secret):
            secret = secrets.token_hex(16)
            account.settings["secret"] = secret
        return secret.lower()

    @staticmethod
    def _validated_tag(account: UserAccount) -> str:
        tag = str(account.settings.get("ad_tag") or "")
        if tag and not _TAG_RE.match(tag):
            raise CoreError(
                "Telegram WEB ad_tag must be empty or a 32-char hex string")
        return tag.lower()

    def _store_upsert(self, account: UserAccount) -> None:
        store = self._backend.accounts_on_disk()
        store[account.account_id] = {
            "secret": self._ensure_secret(account),
            "ad_tag": self._validated_tag(account),
            "enabled": bool(account.enabled),
        }
        self._backend.save_accounts(store)

    def _store_remove(self, account_id: str) -> None:
        store = self._backend.accounts_on_disk()
        if store.pop(account_id, None) is not None:
            self._backend.save_accounts(store)

    def _write_current(self) -> None:
        inbounds = self._inbounds()
        if inbounds:
            self._resolve_public_ips(inbounds)
        self._backend.write_config(inbounds, self._persisted_accounts())

    async def _apply(self) -> None:
        if not self._inbounds():
            return
        self._write_current()
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.reload)

    async def create_account(self, account: UserAccount) -> None:
        self._ensure_secret(account)  # minted in place → service persists
        self._store_upsert(account)
        await self._apply()
        if account.enabled:
            # a previous API disable override survives config reloads;
            # clear it or a resumed user stays cut (verified live)
            await self._live_enable(account.account_id)

    async def update_account(self, account: UserAccount) -> None:
        await self.create_account(account)

    async def _live_cut(self, account_id: str) -> None:
        """Close the user's live WEB sessions via the control API.
        Best-effort when the daemon is down (nothing is live then);
        the re-render that follows removes admission regardless."""
        if await asyncio.to_thread(self._backend.is_running):
            try:
                await asyncio.to_thread(
                    self._backend.disable_user, account_id)
            except CoreError as exc:
                logger.warning("telegram-web live cut for %s failed: %s",
                               account_id, exc)

    async def _live_enable(self, account_id: str) -> None:
        if await asyncio.to_thread(self._backend.is_running):
            try:
                await asyncio.to_thread(
                    self._backend.enable_user, account_id)
            except CoreError as exc:
                logger.warning("telegram-web enable for %s failed: %s",
                               account_id, exc)

    async def delete_account(self, account_id: str) -> None:
        await self._live_cut(account_id)
        self._store_remove(account_id)
        self._usage.forget(account_id)
        await self._apply()

    async def suspend_account(self, account_id: str) -> None:
        await self._live_cut(account_id)
        store = self._backend.accounts_on_disk()
        if account_id in store:
            store[account_id]["enabled"] = False
            self._backend.save_accounts(store)
        await self._apply()

    async def resume_account(self, account: UserAccount) -> None:
        account.enabled = True
        await self.create_account(account)

    async def rotate_credentials(self, account: UserAccount) -> UserAccount:
        await self._live_cut(account.account_id)
        account.settings["secret"] = secrets.token_hex(16)
        await self.create_account(account)
        return account

    async def sync_accounts(self, accounts: list[UserAccount]) -> None:
        store: dict[str, dict[str, Any]] = {}
        for account in accounts:
            store[account.account_id] = {
                "secret": self._ensure_secret(account),
                "ad_tag": self._validated_tag(account),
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
        # No default inbound on purpose (see metadata): the operator
        # creates the first vhost with their own domain + certificate.

    async def update(self, version: str | None = None) -> str:
        install = getattr(self._backend, "install_binary", None)
        if not callable(install):
            raise CoreError("telegram-web backend cannot self-install")
        return str(await asyncio.to_thread(install, version))

    async def uninstall(self, purge: bool = False) -> None:
        await self.stop()
        if purge:
            import shutil
            shutil.rmtree(self._backend.work_dir, ignore_errors=True)

    async def start(self) -> None:
        if not self._inbounds():
            raise CoreError(
                "Telegram WEB core has no inbound — create one with "
                "your domain first (the guide in the Cores tab walks "
                "through domain + certificate)")
        self._write_current()
        await asyncio.to_thread(self._backend.start)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        if running:
            # pick up ACME-renewed certificates without operator action
            await asyncio.to_thread(self._backend.maybe_reload_certs)
        version = await self.version()
        return CoreStatus(
            core_id="telegram-web",
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=HealthStatus.HEALTHY if running else HealthStatus.UNKNOWN,
            core_version=version.version,
            version_reason=version.reason,
            message=None if self._inbounds()
            else "no inbound configured yet — create one with your domain",
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    async def listener_claims(self) -> list[ListenerClaim]:
        if not self._inbounds():
            return []
        return [ListenerClaim(
            core_id="telegram-web", protocol="web", transport="tcp",
            address="0.0.0.0", port=443,
            label=", ".join(str(ib.get("hostname"))
                            for ib in self._inbounds()))]

    # ------------------------------------------------------------------ #
    # metrics
    # ------------------------------------------------------------------ #
    def _parse_metrics(self) -> tuple[dict[str, tuple[int, int]],
                                      dict[str, int]]:
        """({user: (from_client, to_client)}, {user: live connections})."""
        text = self._backend.fetch_metrics()
        octets: dict[str, list[int]] = {}
        live: dict[str, int] = {}
        for line in text.splitlines():
            m = _METRIC_RE.match(line.strip())
            if not m:
                continue
            name, user, value = m.group(1), m.group(2), int(float(m.group(3)))
            if name == "connections_current":
                live[user] = value
            else:
                slot = octets.setdefault(user, [0, 0])
                slot[0 if name == "octets_from_client_total" else 1] = value
        return ({u: (v[0], v[1]) for u, v in octets.items()}, live)

    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        await asyncio.to_thread(self._backend.maybe_reload_certs)
        try:
            octets, _ = await asyncio.to_thread(self._parse_metrics)
        except CoreError:
            return []
        wanted = set(account_ids) if account_ids is not None else set(octets)
        records: list[UsageRecord] = []
        for account_id in sorted(wanted):
            up, down = octets.get(account_id, (0, 0))
            d_up, d_down = self._usage.observe(account_id, up, down)
            if d_up or d_down:
                records.append(UsageRecord(
                    core_id="telegram-web", account_id=account_id,
                    uplink_bytes=d_up, downlink_bytes=d_down))
        return records

    async def get_online_devices(
        self, account_ids: list[str] | None = None,
    ) -> list[DeviceSession]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        try:
            _, live = await asyncio.to_thread(self._parse_metrics)
        except CoreError:
            return []
        wanted = set(account_ids) if account_ids is not None else set(live)
        return [DeviceSession(
            core_id="telegram-web", account_id=account_id, ip=None,
            metadata={"connections": live[account_id]})
            for account_id in sorted(wanted) if live.get(account_id, 0) > 0]

    # ------------------------------------------------------------------ #
    # client config — tg://webproxy link (no port; fixed 443 upstream)
    # ------------------------------------------------------------------ #
    def _link_for(self, account: UserAccount,
                  inbound: dict[str, Any]) -> ClientConfig:
        host = str(inbound.get("hostname") or "").strip().lower()
        if not host:
            raise CoreError("Telegram WEB inbound has no hostname")
        secret = self._ensure_secret(account)
        mode = str(inbound.get("secret_mode") or "dd").lower()
        delivered = f"dd{secret}" if mode == "dd" else secret
        return ClientConfig(
            core_id="telegram-web", protocol="web", engine="telegram-web",
            payload={
                "format": "share-url",
                "url": f"tg://webproxy?server={host}&secret={delivered}",
                "server": host,
                "port": 443,
                "secret": delivered,
                "ad_tag": str(account.settings.get("ad_tag") or ""),
            },
            display_name="Telegram WEB",
            inbound_tag=str(inbound.get("tag") or "telegram-web-443"),
        )

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
        context: Any | None = None,
    ) -> ClientConfig:
        inbounds = self._inbounds()
        if not inbounds:
            raise CoreError(
                "Telegram WEB core has no inbound to build a config for")
        inbound = inbounds[0]
        tags = account.settings.get("inbound_tags") or []
        for ib in inbounds:
            if (ib.get("tag") or "telegram-web-443") in tags:
                inbound = ib
                break
        return self._link_for(account, inbound)

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None,
    ) -> list[ClientConfig]:
        return [self._link_for(account, ib) for ib in self._inbounds()]
