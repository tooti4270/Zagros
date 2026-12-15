"""OpenConnect core: ocserv with per-user username/password accounts.

ocserv is a TLS VPN daemon compatible with Cisco AnyConnect and the open
source OpenConnect clients. This driver provisions users into ocserv's
plain-auth passwd file (SHA-512 crypt hashes, generated via openssl over
stdin), manages the single TLS/DTLS listener, and folds usage from
ocserv's own stats — occtl interim session counters plus the disconnect
script's authoritative finals — through a durable ledger so every byte
is counted exactly once.
"""
from __future__ import annotations

import asyncio
import copy
import ipaddress
import logging
import re
import secrets
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any, ClassVar

from app.cores.base import BaseCoreDriver
from app.cores.delivery import (
    ArtifactKind, DeliveryArtifact, DeliveryContext, DeliveryField,
    DeliveryProfile, DeliverySection, resolve_delivery_host,
)
from app.cores.drivers.openconnect.accounting import (
    LedgerSession, OpenConnectAccountingLedger, session_identity,
)
from app.cores.drivers.openconnect.backend import LocalOpenConnectBackend
from app.cores.exceptions import CoreError
from app.cores.types import (
    Capability, ClientConfig, CoreFeatureCapability, CoreMetadata, CoreState,
    CoreStatus, DeviceSession, FeatureAvailability, HealthStatus, ListenerClaim,
    UsageRecord, UserAccount,
)

logger = logging.getLogger("zagros.cores.drivers.openconnect")

_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._@-]{1,190}$")
_ALLOWED_INBOUND_KEYS = {
    "tag", "protocol", "listen", "port", "subnet", "dns",
    "max_same_clients", "full_tunnel", "transport", "security",
}

DEFAULT_OC_INBOUND = {
    "tag": "openconnect-default",
    "protocol": "openconnect",
    "listen": "0.0.0.0",
    "port": 443,
    "subnet": "10.80.0.0/24",
    "dns": ["1.1.1.1", "8.8.8.8"],
    "max_same_clients": 1,
    "full_tunnel": True,
}


class OpenConnectDriver(BaseCoreDriver):
    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="openconnect",
        name="OpenConnect",
        description=(
            "OpenConnect (ocserv) server: AnyConnect-compatible TLS/DTLS VPN "
            "with per-user username/password accounts and occtl-based usage "
            "accounting."
        ),
        protocols=["openconnect"],
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.ONLINE_TRACKING,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.UDP_SUPPORT,
        },
        feature_capabilities={
            "inbound": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="ocserv TLS/DTLS listener with plain username/password auth",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="OpenConnect outbound is not implemented",
            ),
        },
        config_schema={
            "type": "object",
            "properties": {
                "work_dir": {"type": "string"},
                "executable_path": {"type": "string"},
                "occtl_path": {"type": "string"},
                "server_cert_path": {"type": "string"},
                "server_key_path": {"type": "string"},
                "advertise_host": {"type": "string"},
                "inbounds": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["tag", "protocol", "listen", "port", "subnet"],
                        "properties": {
                            "tag": {"type": "string", "minLength": 1},
                            "protocol": {"type": "string", "enum": ["openconnect"]},
                            # null = wizard spec without a listen;
                            # normalisation defaults it to 0.0.0.0
                            "listen": {"type": ["string", "null"]},
                            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "subnet": {"type": "string", "minLength": 1},
                            # wizard submits a comma string, the stored
                            # document a list — the driver parses both
                            "dns": {"type": ["array", "string"],
                                    "items": {"type": "string"}},
                            "max_same_clients": {"type": "integer", "minimum": 0},
                            "full_tunnel": {"type": "boolean"},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/openconnect",
            "executable_path": "ocserv",
            "occtl_path": "occtl",
            "server_cert_path": "",
            "server_key_path": "",
            "advertise_host": "",
            "inbounds": [],
        },
        driver_version="1.0.0",
        homepage="https://ocserv.gitlab.io/www/",
        studio_inbounds_path="/inbounds",
        studio_max_inbounds=1,
        stop_when_no_inbounds=True,
    )

    def __init__(
        self, settings: dict[str, Any] | None = None, *, backend: Any | None = None,
        ledger: OpenConnectAccountingLedger | None = None,
    ) -> None:
        super().__init__(settings)
        inbounds = self.settings.get("inbounds")
        if not inbounds:
            self.settings["inbounds"] = [copy.deepcopy(DEFAULT_OC_INBOUND)]
        else:
            self.settings["inbounds"] = copy.deepcopy(inbounds)
        self._backend = backend or LocalOpenConnectBackend(self.settings)
        self._accounting_path = getattr(
            self._backend, "accounting_path",
            "/var/lib/zagros/cores/openconnect/accounting.sqlite3")
        self._ledger: OpenConnectAccountingLedger | None = ledger
        # Fold state, keyed on SESSION identity (closure item 2): how many
        # of each session's bytes this driver has already emitted to the
        # panel.  The recorder persists it in the panel DB (see
        # usage_tracker_snapshot), so it survives container recreates AND
        # core reinstalls — the two events that wipe the driver ledger
        # and used to make a re-presented closed session fold twice.
        self._folded_sessions: dict[str, tuple[int, int]] = {}
        # Legacy account-level baselines (pre-identity panels) restored
        # without a session split: held as a per-account seed and absorbed
        # by the oldest sessions' deltas first, never re-emitted.
        self._fold_seed: dict[str, tuple[int, int]] = {}
        self._accounts: dict[str, UserAccount] = {}
        self._hash_cache: dict[tuple[str, str], str] = {}
        self._cert_paths: dict[str, str] = {}

    # ------------------------------------------------------------------ #
    # Inbound normalisation + Studio                                     #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _parse_dns(value: Any) -> list[str]:
        raw = value if isinstance(value, list) else str(value or "").split(",")
        result: list[str] = []
        for item in raw:
            text = str(item).strip()
            if not text:
                continue
            try:
                ipaddress.ip_address(text)
            except ValueError as exc:
                raise CoreError(f"invalid OpenConnect DNS address '{text}'") from exc
            result.append(text)
        return result[:2]

    def _normalize_inbound(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise CoreError("OpenConnect inbound must be an object")
        unknown = sorted(set(raw) - _ALLOWED_INBOUND_KEYS)
        if unknown:
            raise CoreError(f"unsupported OpenConnect inbound fields: {unknown}")
        tag = str(raw.get("tag") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", tag):
            raise CoreError("OpenConnect inbound tag must be 1-64 safe characters")
        if raw.get("protocol") != "openconnect":
            raise CoreError("OpenConnect core accepts only protocol='openconnect'")
        port = int(raw.get("port") or 0)
        if not 1 <= port <= 65535:
            raise CoreError("OpenConnect port must be between 1 and 65535")
        try:
            network = ipaddress.ip_network(str(raw.get("subnet") or ""), strict=True)
        except ValueError as exc:
            raise CoreError(f"invalid OpenConnect IPv4 subnet: {exc}") from exc
        if network.version != 4 or not network.is_private or network.num_addresses < 8:
            raise CoreError("OpenConnect subnet must be a private IPv4 network with at least 8 addresses")
        max_same = int(raw.get("max_same_clients") if raw.get("max_same_clients") is not None else 1)
        if max_same < 0:
            raise CoreError("max_same_clients must be >= 0 (0 = unlimited)")
        return {
            "tag": tag, "protocol": "openconnect",
            "listen": str(raw.get("listen") or "0.0.0.0"), "port": port,
            "subnet": str(network), "dns": self._parse_dns(raw.get("dns") or "1.1.1.1,8.8.8.8"),
            "max_same_clients": max_same,
            "full_tunnel": bool(raw.get("full_tunnel", True)),
        }

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        rows = (document or {}).get("inbounds") or []
        if not isinstance(rows, list):
            return ["OpenConnect inbounds must be an array"]
        if len(rows) > 1:
            return ["ocserv runs one listener per process; multiple inbounds are unsupported"]
        if not rows:
            return []
        try:
            self._normalize_inbound(rows[0])
        except CoreError as exc:
            return [str(exc)]
        return []

    def export_config_document(self) -> dict[str, Any]:
        return {"inbounds": copy.deepcopy(self.settings.get("inbounds") or [])}

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        rows = (document or {}).get("inbounds") or []
        old_settings = copy.deepcopy(self.settings)
        was_running = await asyncio.to_thread(self._backend.is_running)
        try:
            if was_running:
                await asyncio.to_thread(self._backend.stop)
            self.settings["inbounds"] = (
                [self._normalize_inbound(rows[0])] if rows else [])
            if not rows:
                return
            await asyncio.to_thread(self._materialize)
            if was_running:
                await asyncio.to_thread(self._backend.start)
        except Exception:
            self.settings.clear()
            self.settings.update(old_settings)
            try:
                await asyncio.to_thread(self._materialize)
                if was_running:
                    await asyncio.to_thread(self._backend.start)
            except Exception as rollback_exc:
                logger.error("OpenConnect Studio rollback failed: %s", rollback_exc)
            raise

    def _listener(self, *, required: bool = True) -> dict[str, Any] | None:
        rows = self.settings.get("inbounds") or []
        if not rows:
            if required:
                raise CoreError("configure the OpenConnect inbound before starting")
            return None
        return self._normalize_inbound(rows[0])

    # ------------------------------------------------------------------ #
    # Rendering                                                          #
    # ------------------------------------------------------------------ #
    def _server_id(self) -> str:
        return str(self.settings.get("advertise_host") or "").strip() or "zagros-openconnect"

    def render_config(self, listener: dict[str, Any], cert_paths: dict[str, str]) -> str:
        network = ipaddress.ip_network(listener["subnet"], strict=True)
        lines = [
            "# Zagros-owned ocserv configuration.",
            f'auth = "plain[passwd={self._backend.passwd_path}]"',
            f"tcp-port = {listener['port']}",
            f"udp-port = {listener['port']}",
            f"listen-host = {listener['listen']}" if listener["listen"] != "0.0.0.0" else "",
            f"socket-file = {self._backend.socket_path}",
            f"occtl-socket-file = {self._backend.occtl_socket_path}",
            f"pid-file = {self._backend.pid_path}",
            f"server-cert = {cert_paths['cert_path']}",
            f"server-key = {cert_paths['key_path']}",
            "device = vpns",
            f"ipv4-network = {network.network_address}",
            f"ipv4-netmask = {network.netmask}",
            "isolate-workers = false",
            "use-occtl = true",
            f"max-same-clients = {listener['max_same_clients']}",
            f"disconnect-script = {self._backend.hook_path}",
            "cisco-client-compat = true",
            # Speed: DTLS MTU discovery avoids fragmentation on lossy
            # paths; keepalive/dpd tuned so NAT mappings survive.
            "mtu-discovery = true",
            "keepalive = 30",
            "dpd = 90",
            "mobile-dpd = 90",
        ]
        if listener["full_tunnel"]:
            lines.append("route = default")
        for server in listener["dns"]:
            lines.append(f"dns = {server}")
        return "\n".join(line for line in lines if line) + "\n"

    def render_passwd(self) -> str:
        lines = ["# Zagros-owned ocserv passwd. Mode 0600."]
        for account_id in sorted(self._accounts):
            account = self._accounts[account_id]
            if not account.enabled:
                continue
            self._validate_account(account)
            key = (account_id, str(account.settings["password"]))
            hashed = self._hash_cache.get(key)
            if hashed is None:
                hashed = self._backend.hash_password(key[1])
                self._hash_cache[key] = hashed
            lines.append(f"{account_id}:*:{hashed}")
        return "\n".join(lines) + "\n"

    def render_hook(self) -> str:
        return """#!/usr/local/bin/python3
import sys
sys.path.insert(0, "/code")
from app.cores.drivers.openconnect.accounting import hook_from_environment
hook_from_environment(%r)
""" % (self._backend.accounting_path,)

    def _materialize(self) -> None:
        listener = self._listener(required=False)
        if listener is None:
            return
        if not self._cert_paths:
            self._cert_paths = self._backend.ensure_server_cert(self._server_id())
        self._backend.configure(
            self.render_config(listener, self._cert_paths),
            self.render_passwd(),
            self.render_hook(),
        )

    # ------------------------------------------------------------------ #
    # Lifecycle                                                          #
    # ------------------------------------------------------------------ #
    async def install(self) -> None:
        await asyncio.to_thread(self._backend.install_packages)
        await asyncio.to_thread(self._backend.verify_installation)
        self._cert_paths = await asyncio.to_thread(
            self._backend.ensure_server_cert, self._server_id())
        if not self.settings.get("inbounds"):
            self.settings["inbounds"] = [copy.deepcopy(DEFAULT_OC_INBOUND)]
        self._materialize()

    async def update(self, version: str | None = None) -> str:
        await asyncio.to_thread(self._backend.install_packages)
        await asyncio.to_thread(self._backend.verify_installation)
        probe = await self.version()
        return probe.version or ""

    async def uninstall(self, purge: bool = False) -> None:
        if purge:
            await asyncio.to_thread(self._backend.purge)
        else:
            await asyncio.to_thread(self._backend.stop)

    async def start(self) -> None:
        self._listener()
        await asyncio.to_thread(self._materialize)
        await asyncio.to_thread(self._backend.start)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        version = await self.version()
        health = HealthStatus.UNKNOWN
        metrics = None
        if running:
            try:
                sessions = await asyncio.to_thread(self._backend.sessions)
                metrics = await asyncio.to_thread(self._backend.metrics)
                metrics.active_sessions = len(sessions)
                metrics.active_accounts = len({s.username for s in sessions})
                health = HealthStatus.HEALTHY
            except CoreError:
                health = HealthStatus.DEGRADED
        return CoreStatus(
            core_id="openconnect",
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=health, core_version=version.version,
            version_reason=version.reason, metrics=metrics,
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    async def listener_claims(self) -> list[ListenerClaim]:
        listener = self._listener(required=False)
        if not listener:
            return []
        return [
            ListenerClaim(core_id="openconnect", protocol="openconnect", transport="tcp",
                          address=listener["listen"], port=listener["port"],
                          label="OpenConnect TLS (TCP)"),
            ListenerClaim(core_id="openconnect", protocol="openconnect-dtls", transport="udp",
                          address=listener["listen"], port=listener["port"],
                          label="OpenConnect DTLS (UDP)"),
        ]

    # ------------------------------------------------------------------ #
    # Accounts                                                           #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _validate_account(account: UserAccount) -> None:
        if account.protocol != "openconnect":
            raise CoreError("OpenConnect core accepts only protocol='openconnect'")
        if not _ACCOUNT_RE.fullmatch(account.account_id):
            raise CoreError("OpenConnect account id contains unsupported characters")
        password = str(account.settings.get("password") or "")
        if not password or len(password) > 256 or any(ch in password for ch in "\r\n\0"):
            raise CoreError("OpenConnect account password is missing or unsafe")

    @staticmethod
    def _ensure_password(account: UserAccount) -> None:
        if not account.settings.get("password"):
            account.settings["password"] = secrets.token_urlsafe(24)

    async def _publish_accounts(self) -> None:
        if not self._listener(required=False):
            return
        await asyncio.to_thread(self._materialize)

    def account_teardown_capability(self) -> str:
        return "targeted"

    async def create_account(self, account: UserAccount) -> None:
        self._ensure_password(account)
        self._validate_account(account)
        previous = self._accounts.get(account.account_id)
        self._accounts[account.account_id] = account
        try:
            await self._publish_accounts()
        except Exception:
            if previous is None:
                self._accounts.pop(account.account_id, None)
            else:
                self._accounts[account.account_id] = previous
            await self._publish_accounts()
            raise

    async def update_account(self, account: UserAccount) -> None:
        self._ensure_password(account)
        self._validate_account(account)
        previous = self._accounts.get(account.account_id)
        self._accounts[account.account_id] = account
        try:
            await self._publish_accounts()
            if previous and (not account.enabled or
                             previous.settings.get("password") != account.settings.get("password")):
                await asyncio.to_thread(self._backend.disconnect_account, account.account_id)
        except Exception:
            if previous is None:
                self._accounts.pop(account.account_id, None)
            else:
                self._accounts[account.account_id] = previous
            await self._publish_accounts()
            raise

    async def delete_account(self, account_id: str) -> None:
        previous = self._accounts.pop(account_id, None)
        try:
            await self._publish_accounts()
            await asyncio.to_thread(self._backend.disconnect_account, account_id)
            await asyncio.to_thread(self._accounting_ledger().forget_account, account_id)
        except Exception:
            if previous is not None:
                self._accounts[account_id] = previous
                await self._publish_accounts()
            raise

    async def suspend_account(self, account_id: str) -> None:
        existing = self._accounts.get(account_id)
        if existing is None:
            return
        await self.update_account(existing.model_copy(update={"enabled": False}))

    async def resume_account(self, account: UserAccount) -> None:
        existing = self._accounts.get(account.account_id)
        if existing is not None and not account.settings:
            account = existing.model_copy(update={"enabled": True})
        else:
            account = account.model_copy(update={"enabled": True})
        await self.update_account(account)

    async def sync_accounts(self, accounts: list[UserAccount]) -> None:
        desired: dict[str, UserAccount] = {}
        for account in accounts:
            self._ensure_password(account)
            self._validate_account(account)
            desired[account.account_id] = account
        previous = self._accounts
        self._accounts = desired
        try:
            await self._publish_accounts()
        except Exception:
            self._accounts = previous
            await self._publish_accounts()
            raise

    # ------------------------------------------------------------------ #
    # Usage + online                                                     #
    # ------------------------------------------------------------------ #
    def _accounting_ledger(self) -> OpenConnectAccountingLedger:
        if self._ledger is None:
            self._ledger = OpenConnectAccountingLedger(self._accounting_path)
        return self._ledger

    # ------------------------------------------------------------------ #
    # Session-identity fold (closure item 2)                             #
    # ------------------------------------------------------------------ #
    #: The hook derives a final's connect epoch as now − STATS_DURATION
    #: while interim polls read occtl's raw_connected_at; the two can
    #: disagree by a rounding second.  A closed session re-presented after
    #: a reinstall whose identity is within this window of an already
    #: folded one — same account, same ocserv session id — is the same
    #: session.  A genuinely new session reusing the id connects at a
    #: clearly different time, so the window cannot merge two sessions.
    _IDENTITY_TOLERANCE_SECONDS = 2

    def _match_folded_identity(self, entry: LedgerSession) -> str | None:
        """The folded identity this ledger entry belongs to, if any."""
        if entry.identity in self._folded_sessions:
            return entry.identity
        if not entry.closed:
            return None
        for known in self._folded_sessions:
            account, _, rest = known.partition("|")
            session_id, _, connected = rest.partition("|")
            if (account == entry.account_id and session_id == entry.session_id
                    and connected.isdigit()
                    and abs(int(connected) - entry.connected_at)
                    <= self._IDENTITY_TOLERANCE_SECONDS):
                return known
        return None

    def _fold_sessions(
        self, entries: list[LedgerSession], wanted: set[str],
    ) -> dict[str, tuple[int, int]]:
        """Advance the fold over ledger sessions; return per-account deltas.

        A session contributes only bytes beyond what the fold has already
        emitted FOR THAT SESSION IDENTITY — so a ledger rebuilt from
        scratch by a core reinstall, re-presenting a closed session the
        panel already credited, contributes exactly 0 for it, while a
        genuinely new session (new identity) folds in full, exactly once.
        """
        emitted: dict[str, tuple[int, int]] = {}
        ordered = sorted(
            (e for e in entries if e.account_id in wanted),
            key=lambda e: (e.connected_at, e.session_id, e.closed),
        )
        for entry in ordered:
            identity = self._match_folded_identity(entry) or entry.identity
            prev_up, prev_down = self._folded_sessions.get(identity, (0, 0))
            if entry.closed:
                # A final is authoritative for its own session: bytes at
                # or below the already-folded mark are a replay, never a
                # fresh counter generation (cf. SessionUsageTracker).
                delta_up = max(0, entry.uplink - prev_up)
                delta_down = max(0, entry.downlink - prev_down)
            else:
                # Live counters only grow within one session identity;
                # keep reset-safe delta semantics for safety.
                delta_up = (entry.uplink - prev_up if entry.uplink >= prev_up
                            else entry.uplink)
                delta_down = (entry.downlink - prev_down
                              if entry.downlink >= prev_down else entry.downlink)
            if entry.closed:
                # The tombstone only ever moves UP: a skewed replay that
                # reports less than the folded mark must not lower it,
                # or the true final would emit the difference twice.
                self._folded_sessions[identity] = (
                    max(prev_up, entry.uplink), max(prev_down, entry.downlink))
            else:
                self._folded_sessions[identity] = (entry.uplink, entry.downlink)
            if not (delta_up or delta_down):
                continue
            # Absorb any unrestored-split legacy seed before emitting:
            # those bytes were folded by the pre-identity fold already.
            seed_up, seed_down = self._fold_seed.get(entry.account_id, (0, 0))
            if seed_up or seed_down:
                absorbed_up = min(delta_up, seed_up)
                absorbed_down = min(delta_down, seed_down)
                self._fold_seed[entry.account_id] = (
                    seed_up - absorbed_up, seed_down - absorbed_down)
                delta_up -= absorbed_up
                delta_down -= absorbed_down
            if delta_up or delta_down:
                up, down = emitted.get(entry.account_id, (0, 0))
                emitted[entry.account_id] = (up + delta_up, down + delta_down)
        return emitted

    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        sessions = []
        if await asyncio.to_thread(self._backend.is_running):
            sessions = await asyncio.to_thread(self._backend.sessions)
        ledger = self._accounting_ledger()
        await asyncio.to_thread(ledger.observe, sessions)
        entries = await asyncio.to_thread(ledger.session_counters)
        if account_ids is not None:
            wanted = set(account_ids)
        else:
            wanted = {entry.account_id for entry in entries}
        emitted = self._fold_sessions(entries, wanted)
        return [
            UsageRecord(core_id="openconnect", account_id=account_id,
                        uplink_bytes=up, downlink_bytes=down)
            for account_id, (up, down) in sorted(emitted.items())
            if up or down
        ]

    # ---- fold persistence: the tombstone lives in the panel DB -------- #
    _SESSION_KEY_INFIX = "::oc-session::"

    def usage_tracker_snapshot(
        self, account_ids: list[str] | None = None,
    ) -> dict[str, tuple[int, int]]:
        """Fold state for the recorder to persist in the panel DB.

        Per account: the account total (sum of its sessions' folded bytes
        plus any unabsorbed legacy seed), and one entry per folded
        session under ``<account>::oc-session::<session id>@<connected
        at>``.  The recorder stores these in the panel's usage_baselines
        table, which survives container recreate and core reinstall —
        unlike the driver ledger in the core's work dir.
        """
        wanted = set(account_ids) if account_ids is not None else None
        out: dict[str, tuple[int, int]] = {}
        per_account: dict[str, tuple[int, int]] = {}
        for identity, (up, down) in self._folded_sessions.items():
            account_id, _, rest = identity.partition("|")
            session_id, _, connected = rest.partition("|")
            if wanted is not None and account_id not in wanted:
                continue
            key = (f"{account_id}{self._SESSION_KEY_INFIX}"
                   f"{session_id}@{connected}")
            out[key] = (up, down)
            sum_up, sum_down = per_account.get(account_id, (0, 0))
            per_account[account_id] = (sum_up + up, sum_down + down)
        for account_id, seed in self._fold_seed.items():
            if wanted is not None and account_id not in wanted:
                continue
            if seed == (0, 0) and account_id not in per_account:
                continue
            sum_up, sum_down = per_account.get(account_id, (0, 0))
            per_account[account_id] = (sum_up + seed[0], sum_down + seed[1])
        out.update(per_account)
        return out

    def restore_usage_baselines(self, baselines: dict) -> None:
        """Hand persisted fold state back (boot restore / fold rewind).

        Session entries rebuild the per-session tombstone exactly.
        An account-level entry is the total the panel had credited for
        the account; whatever part of it is not explained by the session
        entries becomes the legacy seed, so pre-identity baselines keep
        their exactly-once guarantee without inventing a session split.
        """
        account_totals: dict[str, tuple[int, int]] = {}
        for key, totals in (baselines or {}).items():
            key = str(key)
            up, down = int(totals[0]), int(totals[1])
            if self._SESSION_KEY_INFIX in key:
                account_id, _, tail = key.partition(self._SESSION_KEY_INFIX)
                session_id, _, connected = tail.partition("@")
                if not account_id or not session_id:
                    continue
                identity = session_identity(
                    account_id, session_id,
                    int(connected) if connected.isdigit() else 0)
                self._folded_sessions[identity] = (up, down)
            elif "::" not in key:
                account_totals[key] = (up, down)
        for account_id, (up, down) in account_totals.items():
            folded_up = folded_down = 0
            for identity, (f_up, f_down) in self._folded_sessions.items():
                if identity.partition("|")[0] == account_id:
                    folded_up += f_up
                    folded_down += f_down
            self._fold_seed[account_id] = (
                max(0, up - folded_up), max(0, down - folded_down))

    async def get_online_devices(
        self, account_ids: list[str] | None = None,
    ) -> list[DeviceSession]:
        wanted = set(account_ids) if account_ids is not None else None
        sessions = await asyncio.to_thread(self._backend.sessions)
        now = datetime.now(timezone.utc)
        return [
            DeviceSession(
                core_id="openconnect", account_id=session.username,
                ip=session.remote_ip or None,
                connected_at=(datetime.fromtimestamp(session.connected_at_epoch, tz=timezone.utc)
                              if session.connected_at_epoch else now),
                last_activity=now,
                metadata={"virtual_ipv4": session.virtual_ipv4,
                          "device": session.device,
                          "session_id": session.session_id},
            )
            for session in sessions
            if wanted is None or session.username in wanted
        ]

    # ------------------------------------------------------------------ #
    # Delivery                                                           #
    # ------------------------------------------------------------------ #
    def _delivery_values(
        self, account: UserAccount, context: DeliveryContext | None = None,
    ) -> tuple[str, dict[str, Any]]:
        self._validate_account(account)
        listener = self._listener()
        host = resolve_delivery_host(
            self.settings.get("advertise_host"), context,
            fallback=listener["listen"], allow_loopback=False,
        )
        if not host:
            raise CoreError("OpenConnect public advertise host is not configured")
        return host, listener

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
    ) -> ClientConfig:
        host, listener = self._delivery_values(account, node)
        return ClientConfig(
            core_id="openconnect", protocol="openconnect", engine="openconnect",
            payload={
                "server": host, "port": listener["port"],
                "username": account.account_id,
                "password": account.settings["password"],
                "transport": "TLS+DTLS", "inbound": listener["tag"],
                "sni": host, "server_identity": host,
            },
            display_name=f"OpenConnect · {listener['tag']}",
            inbound_tag=listener["tag"],
        )

    async def describe_delivery(
        self, account: UserAccount, context: DeliveryContext | None = None,
    ) -> DeliveryProfile:
        host, listener = self._delivery_values(account, context)
        return DeliveryProfile(
            core_id="openconnect",
            sections=[DeliverySection(
                protocol="openconnect", title="OpenConnect", engine="openconnect",
                inbound_tag=listener["tag"],
                note=f"TLS + DTLS on port {listener['port']} · Cisco AnyConnect compatible",
                artifacts=[
                    DeliveryArtifact(
                        kind=ArtifactKind.FIELDS, label="OpenConnect credentials",
                        fields=[
                            DeliveryField(key="server", label="Server",
                                          value=f"{host}:{listener['port']}"),
                            DeliveryField(key="username", label="Username",
                                          value=account.account_id),
                            DeliveryField(key="password", label="Password",
                                          value=str(account.settings["password"]), secret=True),
                        ],
                    ),
                    DeliveryArtifact(
                        kind=ArtifactKind.NOTE, label="Client apps",
                        note=(
                            "Connect with Cisco Secure Client (AnyConnect) or "
                            "the OpenConnect app using the server and "
                            "credentials above."
                        ),
                    ),
                ],
            )],
        )
