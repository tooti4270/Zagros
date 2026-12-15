"""WebProxyDriver — GOST v3 as a first-class panel core (Web Proxy family).

Model (see backend.py for the verified daemon facts):

  * One panel-managed ``gost`` daemon per host, REST API over a unix
    socket. Per (account, inbound): one proxy service on the account's
    own allocated port (handler ``http`` / ``socks5`` / ``auto`` from
    the inbound's served-protocol list), a per-account auther holding
    the account's proxy credentials, and three quota objects (in / out
    / total) on the service's listener. The quotas are the accounting
    source AND the hard cap; suspend deletes the service and the
    auther, so the port refuses new connections immediately.
  * USAGE_ACCOUNTING folds the quotas' cumulative ``status.used``
    through per-(account, inbound) marks with the OpenConnect
    discipline: marks are the driver's in-memory fold state, the
    recorder persists them in the panel DB (snapshot/restore below),
    a counter that moves DOWN is a new counter generation (its whole
    value is new traffic), and a deleted account's un-folded tail is
    held as a pending residual for its next read instead of vanishing.

Honestly NOT claimed (documented, no simulation):
  * ONLINE_TRACKING — the pinned daemon exposes no per-account live
    session attribution for proxy services.
  * UDP_SUPPORT — SOCKS5 UDP-associate is unverified against the
    pinned build; only TCP proxying is sold by this core.
  * SPEED_LIMIT — GOST rate limiters exist, but this driver wires no
    per-account apply path for them.
  * Suspend teardown is authorization-grade: deleting the service
    closes the port to NEW connections at once; a flow already
    established may run until it closes on its own.
"""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import string
from collections.abc import AsyncIterator
from typing import Any, ClassVar
from urllib.parse import quote

from app.cores.base import BaseCoreDriver
from app.cores.delivery import (
    ArtifactKind, DeliveryArtifact, DeliveryContext, DeliveryField,
    DeliveryProfile, DeliverySection, resolve_delivery_host,
)
from app.cores.drivers.webproxy.backend import (
    GOST_VERSION, LocalGostBackend, quota_name,
)
from app.cores.exceptions import CoreError
from app.cores.types import (
    Capability, ClientConfig, CoreFeatureCapability, CoreMetadata,
    CoreMetrics, CoreState, CoreStatus, FeatureAvailability, HealthStatus,
    ListenerClaim, UsageRecord, UserAccount,
)

logger = logging.getLogger("zagros.cores.drivers.webproxy")

CORE_ID = "webproxy"
PROTOCOLS = ("http", "socks5")

DEFAULT_INBOUNDS: list[dict[str, Any]] = [
    {"tag": "webproxy-8080", "protocol": "http", "listen": "0.0.0.0",
     "port": 8080, "port_count": 100, "protocols": ["http", "socks5"],
     "transport": "tcp", "security": "none"},
]

_USERNAME_SAFE = re.compile(r"[^A-Za-z0-9._-]+")
_PASSWORD_ALPHABET = string.ascii_letters + string.digits


def _proxy_username(account: UserAccount) -> str:
    """URL-safe proxy username for an account (stable once generated)."""
    existing = str(account.settings.get("proxy_username") or "")
    if existing:
        return existing
    candidate = _USERNAME_SAFE.sub("_", str(account.username or "")).strip("_")
    if not candidate:
        candidate = f"user{account.user_id}"
    account.settings["proxy_username"] = candidate
    return candidate


def _proxy_password(account: UserAccount) -> str:
    """The account's proxy password, generated once into its settings."""
    existing = str(account.settings.get("proxy_password")
                   or account.settings.get("password") or "")
    if not existing:
        existing = "".join(secrets.choice(_PASSWORD_ALPHABET)
                           for _ in range(18))
    account.settings["proxy_password"] = existing
    return existing


class WebProxyDriver(BaseCoreDriver):
    """Driver for the GOST v3 web-proxy daemon (HTTP + SOCKS5)."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id=CORE_ID,
        name="Web Proxy",
        description=(
            "Web Proxy (upstream GOST v3 daemon, MIT): per-user HTTP and "
            "SOCKS5 proxies — every user gets their own port and "
            "credentials (host:port:user:pass), per-user traffic quotas "
            "counted and hard-capped by GOST quota objects, subscription "
            "links http:// and socks5:// per inbound."
        ),
        protocols=list(PROTOCOLS),
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.KEY_ROTATION,
            Capability.HOT_RELOAD,
        },
        feature_capabilities={
            "inbound": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="Multi-inbound Web Proxy listeners; each inbound "
                       "serves HTTP, SOCKS5 or both on per-user ports",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="Web Proxy is a server-only core in this panel; "
                       "no outbound translation",
            ),
            "online_tracking": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="the pinned GOST build exposes no per-account "
                       "live-session attribution for proxy services",
            ),
            "udp_support": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="SOCKS5 UDP-associate is unverified against the "
                       "pinned GOST build; TCP proxying only",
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
                                         "enum": list(PROTOCOLS)},
                            "listen": {"type": "string"},
                            "port": {"type": "integer",
                                     "minimum": 1, "maximum": 65535},
                            "port_count": {"type": "integer",
                                           "minimum": 1, "maximum": 1000},
                            "protocols": {
                                "type": "array",
                                "items": {"type": "string",
                                          "enum": list(PROTOCOLS)},
                            },
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/webproxy",
            "advertise_host": "",
            "release_version": GOST_VERSION,
            "inbounds": [dict(ib) for ib in DEFAULT_INBOUNDS],
        },
        driver_version="1.0.0",
        homepage="https://github.com/go-gost/gost",
        release_repo="go-gost/gost",
        studio_inbounds_path="/inbounds",
        stop_when_no_inbounds=True,
    )

    def __init__(self, settings: dict[str, Any] | None = None,
                 backend: Any | None = None):
        super().__init__(settings)
        self._backend = backend or LocalGostBackend(self.settings)
        # Fold state (recorder-persisted): bytes already emitted per
        # (account, inbound) pair, plus legacy account-level seeds and
        # deleted-account residuals awaiting their next read.
        self._folded: dict[tuple[str, str], tuple[int, int]] = {}
        self._fold_seed: dict[str, tuple[int, int]] = {}
        self._pending: dict[str, tuple[int, int]] = {}

    # ------------------------------------------------------------------ #
    # studio inbounds
    # ------------------------------------------------------------------ #
    def _inbounds(self) -> list[dict[str, Any]]:
        return [ib for ib in (self.settings.get("inbounds") or [])
                if ib.get("port")]

    @staticmethod
    def _normalize_inbound(ib: dict[str, Any]) -> dict[str, Any]:
        protocols: list[str] = []
        for proto in ib.get("protocols") or []:
            proto = str(proto).lower()
            if proto in PROTOCOLS and proto not in protocols:
                protocols.append(proto)
        primary = str(ib.get("protocol") or "").lower()
        if primary not in PROTOCOLS:
            primary = protocols[0] if protocols else "http"
        if primary not in protocols:
            protocols.insert(0, primary)
        if not protocols:
            protocols = [primary]
        try:
            port_count = int(ib.get("port_count") or 100)
        except (TypeError, ValueError):
            port_count = 100
        return {
            "tag": str(ib.get("tag") or ""),
            "protocol": primary,
            "listen": str(ib.get("listen") or "0.0.0.0"),
            "port": int(ib.get("port") or 0),
            "port_count": max(1, min(1000, port_count)),
            "protocols": protocols,
        }

    def normalize_studio_document(self, document: dict[str, Any]) -> dict:
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") in PROTOCOLS or (
                    ib.get("protocols")):
                ib.update(self._normalize_inbound(ib))
        return document

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        ranges: list[tuple[int, int, str]] = []
        seen_tags: set[str] = set()
        for raw in (document or {}).get("inbounds") or []:
            ib = self._normalize_inbound(raw)
            tag = ib["tag"]
            if not tag:
                errors.append("web proxy inbound is missing its tag")
                continue
            if tag in seen_tags:
                errors.append(f"duplicate web proxy inbound tag '{tag}'")
            seen_tags.add(tag)
            port, count = ib["port"], ib["port_count"]
            if not 1 <= port <= 65535:
                errors.append(f"inbound '{tag}' has an invalid port")
                continue
            if port + count - 1 > 65535:
                errors.append(
                    f"inbound '{tag}' port range {port}..{port + count - 1} "
                    "exceeds 65535")
                continue
            for start, end, other in ranges:
                if port <= end and start <= port + count - 1:
                    errors.append(
                        f"inbound '{tag}' port range overlaps inbound "
                        f"'{other}'")
            ranges.append((port, port + count - 1, tag))
        return errors

    def export_config_document(self) -> dict[str, Any]:
        return {"inbounds": [self._normalize_inbound(ib)
                             for ib in self._inbounds()]}

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.normalize_studio_document(document)
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        self.settings["inbounds"] = [
            self._normalize_inbound(ib)
            for ib in (document or {}).get("inbounds") or []
            if str(ib.get("protocol") or "") in PROTOCOLS or ib.get("protocols")]
        state = self._load_state()
        self._reconcile_allocations(state)
        self._save_state(state)
        if not self._inbounds():
            await asyncio.to_thread(self._backend.stop)
            return
        await self._apply(state)

    # ------------------------------------------------------------------ #
    # state + allocation
    # ------------------------------------------------------------------ #
    def _load_state(self) -> dict[str, Any]:
        state = self._backend.state_on_disk()
        state.setdefault("accounts", {})
        state.pop("inbound_ports", None)  # pre-direct-model leftover
        return state

    def _save_state(self, state: dict[str, Any]) -> None:
        self._backend.save_state(state)

    def _reconcile_allocations(self, state: dict[str, Any]) -> None:
        """Assign per-account user ports from each inbound's range.

        Stable: an existing allocation is kept while its inbound and
        range still contain it; freed ports return to the pool.
        """
        inbounds = {ib["tag"]: ib for ib in self._inbounds()}
        accounts: dict[str, Any] = state.setdefault("accounts", {})
        used_ports: dict[str, set[int]] = {tag: set() for tag in inbounds}
        for entry in accounts.values():
            tags = entry.get("tags") or {}
            for tag in list(tags):
                if tag not in inbounds:
                    tags.pop(tag)
        for entry in accounts.values():
            for tag, alloc in (entry.get("tags") or {}).items():
                ib = inbounds[tag]
                port = int(alloc.get("port") or 0)
                if ib["port"] <= port < ib["port"] + ib["port_count"]:
                    used_ports[tag].add(port)
        for entry in accounts.values():
            for tag, alloc in (entry.get("tags") or {}).items():
                ib = inbounds[tag]
                port = int(alloc.get("port") or 0)
                if ib["port"] <= port < ib["port"] + ib["port_count"]:
                    continue
                candidate = ib["port"]
                while candidate in used_ports[tag]:
                    candidate += 1
                if candidate >= ib["port"] + ib["port_count"]:
                    raise CoreError(
                        f"web proxy inbound '{tag}' port range "
                        f"{ib['port']}..{ib['port'] + ib['port_count'] - 1} "
                        "is exhausted")
                alloc["port"] = candidate
                used_ports[tag].add(candidate)

    async def _apply(self, state: dict[str, Any] | None = None) -> None:
        state = state if state is not None else self._load_state()
        await asyncio.to_thread(self._backend.apply, self._inbounds(), state)

    # ------------------------------------------------------------------ #
    # accounts
    # ------------------------------------------------------------------ #
    @staticmethod
    def _validate_account(account: UserAccount) -> None:
        if account.protocol not in PROTOCOLS:
            raise CoreError(
                f"Web Proxy core accepts only protocols {list(PROTOCOLS)}, "
                f"got '{account.protocol}'")

    def _upsert(self, state: dict[str, Any], account: UserAccount, *,
                force_creds: bool = False) -> None:
        entry = (state.get("accounts") or {}).get(account.account_id) or {}
        # Credentials are generated once and then OWNED by the state
        # entry: provisioning re-sends accounts with preserved or EMPTY
        # settings (resume passes settings={}), and neither may rotate
        # the proxy password by accident. Only an explicit rotation
        # (force_creds) or a first provision takes settings' values.
        if entry.get("proxy_username") and not force_creds:
            account.settings["proxy_username"] = entry["proxy_username"]
        if entry.get("proxy_password") and not force_creds:
            account.settings["proxy_password"] = entry["proxy_password"]
        username = _proxy_username(account)
        password = _proxy_password(account)
        # inbound_tags is authoritative when present (provisioning sends
        # the complete desired set); absent = keep the stored grants.
        if "inbound_tags" in account.settings:
            tags = {str(tag): dict((entry.get("tags") or {}).get(str(tag))
                                   or {})
                    for tag in account.settings.get("inbound_tags") or []}
        else:
            tags = dict(entry.get("tags") or {})
        entry.update({
            "user_id": account.user_id,
            "username": account.username,
            "proxy_username": username,
            "proxy_password": password,
            "enabled": bool(account.enabled),
            "data_limit_bytes": account.data_limit_bytes,
            "tags": tags,
        })
        state.setdefault("accounts", {})[account.account_id] = entry

    async def create_account(self, account: UserAccount) -> None:
        self._validate_account(account)
        state = self._load_state()
        self._upsert(state, account)
        self._reconcile_allocations(state)
        self._save_state(state)
        await self._apply(state)

    async def update_account(self, account: UserAccount) -> None:
        await self.create_account(account)

    async def delete_account(self, account_id: str) -> None:
        state = self._load_state()
        entry = (state.get("accounts") or {}).pop(account_id, None)
        if entry is not None:
            # Final read: fold the un-emitted tail into the pending
            # residual so the account's last bytes are not lost when it
            # is read again (re-created) — mirrors the ledger cores.
            counters = await asyncio.to_thread(self._backend.counters)
            up = down = 0
            for tag in (entry.get("tags") or {}):
                cur_up = counters.get(quota_name("i", tag, account_id))
                cur_down = counters.get(quota_name("o", tag, account_id))
                if cur_up is None and cur_down is None:
                    continue
                mark_up, mark_down = self._folded.get(
                    (account_id, tag), (0, 0))
                if cur_up is not None:
                    up += self._delta(cur_up, mark_up)
                if cur_down is not None:
                    down += self._delta(cur_down, mark_down)
                self._folded.pop((account_id, tag), None)
            if up or down:
                p_up, p_down = self._pending.get(account_id, (0, 0))
                self._pending[account_id] = (p_up + up, p_down + down)
            self._save_state(state)
        await self._apply(state)

    async def suspend_account(self, account_id: str) -> None:
        state = self._load_state()
        entry = (state.get("accounts") or {}).get(account_id)
        if entry is None:
            return
        entry["enabled"] = False
        self._save_state(state)
        await self._apply(state)

    async def resume_account(self, account: UserAccount) -> None:
        await self.create_account(
            account.model_copy(update={"enabled": True}))

    async def rotate_credentials(self, account: UserAccount) -> UserAccount:
        self._validate_account(account)
        account.settings["proxy_password"] = "".join(
            secrets.choice(_PASSWORD_ALPHABET) for _ in range(18))
        state = self._load_state()
        self._upsert(state, account, force_creds=True)
        self._reconcile_allocations(state)
        self._save_state(state)
        await self._apply(state)
        return account

    async def sync_accounts(self, accounts: list[UserAccount]) -> None:
        state = self._load_state()
        wanted = set()
        for account in accounts:
            self._validate_account(account)
            self._upsert(state, account)
            wanted.add(account.account_id)
        for account_id in list((state.get("accounts") or {})):
            if account_id not in wanted:
                state["accounts"].pop(account_id)
                for key in [k for k in self._folded if k[0] == account_id]:
                    self._folded.pop(key, None)
        self._reconcile_allocations(state)
        self._save_state(state)
        await self._apply(state)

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
            raise CoreError("web proxy backend cannot self-install")
        tag = await asyncio.to_thread(install, version)
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.stop)
            await asyncio.to_thread(self._backend.start)
            await self._apply()
        return str(tag)

    async def uninstall(self, purge: bool = False) -> None:
        await self.stop()
        if purge:
            import shutil
            shutil.rmtree(self._backend.work_dir, ignore_errors=True)

    async def start(self) -> None:
        if not self._inbounds():
            raise CoreError("Web Proxy core has no inbound — create one first")
        state = self._load_state()
        self._reconcile_allocations(state)
        self._save_state(state)
        await asyncio.to_thread(self._backend.start)
        await self._apply(state)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        version = await self.version()
        state = self._load_state()
        accounts = state.get("accounts") or {}
        return CoreStatus(
            core_id=CORE_ID,
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=HealthStatus.HEALTHY if running else HealthStatus.UNKNOWN,
            core_version=version.version,
            version_reason=version.reason,
            message=None if self._inbounds() else "no inbound configured yet",
            metrics=CoreMetrics(
                active_accounts=sum(1 for e in accounts.values()
                                    if e.get("enabled"))),
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    async def listener_claims(self) -> list[ListenerClaim]:
        state = self._load_state()
        inbounds = {ib["tag"]: ib for ib in self._inbounds()}
        claims: list[ListenerClaim] = []
        for account_id in sorted(state.get("accounts") or {}):
            entry = state["accounts"][account_id]
            if not entry.get("enabled"):
                continue
            for tag, alloc in sorted((entry.get("tags") or {}).items()):
                ib = inbounds.get(tag)
                port = int(alloc.get("port") or 0)
                if ib is None or not port:
                    continue
                claims.append(ListenerClaim(
                    core_id=CORE_ID, protocol="webproxy", transport="tcp",
                    address=ib["listen"], port=port,
                    label=f"Web Proxy · {tag} · {account_id}"))
        return claims

    # ------------------------------------------------------------------ #
    # usage — per (account, inbound) quota counters → fold marks.
    # ------------------------------------------------------------------ #
    @staticmethod
    def _delta(current: int, previous: int) -> int:
        current, previous = max(0, int(current)), max(0, int(previous))
        return current - previous if current >= previous else current

    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        wanted = set(account_ids) if account_ids is not None else None
        state = self._load_state()
        accounts = state.get("accounts") or {}
        counters = await asyncio.to_thread(self._backend.counters)
        emitted: dict[str, tuple[int, int]] = {}

        def _emit(account_id: str, up: int, down: int) -> None:
            if not (up or down):
                return
            seed_up, seed_down = self._fold_seed.get(account_id, (0, 0))
            if seed_up or seed_down:
                absorbed_up = min(up, seed_up)
                absorbed_down = min(down, seed_down)
                self._fold_seed[account_id] = (
                    seed_up - absorbed_up, seed_down - absorbed_down)
                up -= absorbed_up
                down -= absorbed_down
            if up or down:
                e_up, e_down = emitted.get(account_id, (0, 0))
                emitted[account_id] = (e_up + up, e_down + down)

        for account_id in sorted(accounts):
            if wanted is not None and account_id not in wanted:
                continue
            for tag in sorted(accounts[account_id].get("tags") or {}):
                cur_up = counters.get(quota_name("i", tag, account_id))
                cur_down = counters.get(quota_name("o", tag, account_id))
                if cur_up is None and cur_down is None:
                    continue
                mark_up, mark_down = self._folded.get(
                    (account_id, tag), (0, 0))
                d_up = self._delta(cur_up or 0, mark_up)
                d_down = self._delta(cur_down or 0, mark_down)
                self._folded[(account_id, tag)] = (cur_up or 0, cur_down or 0)
                _emit(account_id, d_up, d_down)
        for account_id, (up, down) in list(self._pending.items()):
            if wanted is not None and account_id not in wanted:
                continue
            self._pending.pop(account_id, None)
            _emit(account_id, up, down)
        return [
            UsageRecord(core_id=CORE_ID, account_id=account_id,
                        uplink_bytes=up, downlink_bytes=down)
            for account_id, (up, down) in sorted(emitted.items())
            if up or down
        ]

    # ---- fold persistence: the marks live in the panel DB ------------- #
    _SERVICE_KEY_INFIX = "::wp-svc::"

    def usage_tracker_snapshot(
        self, account_ids: list[str] | None = None,
    ) -> dict[str, tuple[int, int]]:
        wanted = set(account_ids) if account_ids is not None else None
        out: dict[str, tuple[int, int]] = {}
        per_account: dict[str, tuple[int, int]] = {}
        for (account_id, tag), (up, down) in self._folded.items():
            if wanted is not None and account_id not in wanted:
                continue
            out[f"{account_id}{self._SERVICE_KEY_INFIX}{tag}"] = (up, down)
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
        account_totals: dict[str, tuple[int, int]] = {}
        for key, totals in (baselines or {}).items():
            key = str(key)
            up, down = int(totals[0]), int(totals[1])
            if self._SERVICE_KEY_INFIX in key:
                account_id, _, tag = key.partition(self._SERVICE_KEY_INFIX)
                if account_id and tag:
                    self._folded[(account_id, tag)] = (up, down)
            elif "::" not in key:
                account_totals[key] = (up, down)
        for account_id, (up, down) in account_totals.items():
            folded_up = folded_down = 0
            for (acc, _tag), (f_up, f_down) in self._folded.items():
                if acc == account_id:
                    folded_up += f_up
                    folded_down += f_down
            self._fold_seed[account_id] = (
                max(0, up - folded_up), max(0, down - folded_down))

    # ------------------------------------------------------------------ #
    # delivery — per granted inbound: links per served protocol + the
    # credential fields incl. the plain host:port:user:pass line.
    # ------------------------------------------------------------------ #
    def _granted_inbounds(self, account: UserAccount) -> list[dict[str, Any]]:
        inbounds = self._inbounds()
        tags = account.settings.get("inbound_tags") or []
        granted = [ib for ib in inbounds if ib["tag"] in tags]
        return granted or inbounds[:1]

    def _delivery_parts(self, account: UserAccount,
                        context: DeliveryContext | None):
        state = self._load_state()
        entry = (state.get("accounts") or {}).get(account.account_id)
        username = _proxy_username(account)
        password = _proxy_password(account)
        parts = []
        for ib in self._granted_inbounds(account):
            alloc = ((entry or {}).get("tags") or {}).get(ib["tag"]) or {}
            port = int(alloc.get("port") or 0)
            if not port:
                raise CoreError(
                    f"web proxy account {account.account_id} is not "
                    f"provisioned on inbound '{ib['tag']}'")
            host = resolve_delivery_host(
                self.settings.get("advertise_host"), context,
                fallback=ib["listen"])
            if not host:
                raise CoreError(
                    "Web Proxy client config requires settings.advertise_host")
            parts.append((ib, host, port, username, password))
        return parts

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
    ) -> ClientConfig:
        parts = self._delivery_parts(account, node)
        ib, host, port, username, password = parts[0]
        links = {
            proto: f"{proto}://{quote(username, safe='')}:"
                   f"{quote(password, safe='')}@{host}:{port}"
            for proto in ib["protocols"]
        }
        return ClientConfig(
            core_id=CORE_ID, protocol=account.protocol, engine="webproxy",
            payload={"format": "proxy-credentials",
                     "server": host, "port": port,
                     "username": username, "password": password,
                     "links": links,
                     "plain": f"{host}:{port}:{username}:{password}",
                     "protocols": list(ib["protocols"])},
            display_name=f"Web Proxy · {ib['tag']}",
            inbound_tag=ib["tag"],
        )

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None,
    ) -> list[ClientConfig]:
        items: list[ClientConfig] = []
        for ib, host, port, username, password in self._delivery_parts(
                account, node):
            links = {
                proto: f"{proto}://{quote(username, safe='')}:"
                       f"{quote(password, safe='')}@{host}:{port}"
                for proto in ib["protocols"]
            }
            items.append(ClientConfig(
                core_id=CORE_ID, protocol=account.protocol, engine="webproxy",
                payload={"format": "proxy-credentials",
                         "server": host, "port": port,
                         "username": username, "password": password,
                         "links": links,
                         "plain": f"{host}:{port}:{username}:{password}",
                         "protocols": list(ib["protocols"])},
                display_name=f"Web Proxy · {ib['tag']}",
                inbound_tag=ib["tag"]))
        return items

    async def describe_delivery(
        self, account: UserAccount, context: DeliveryContext | None = None,
    ) -> DeliveryProfile:
        sections: list[DeliverySection] = []
        for ib, host, port, username, password in self._delivery_parts(
                account, context):
            artifacts: list[DeliveryArtifact] = []
            for proto in ib["protocols"]:
                link = (f"{proto}://{quote(username, safe='')}:"
                        f"{quote(password, safe='')}@{host}:{port}")
                artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.LINK,
                    label=f"{proto.upper()} proxy link",
                    content=link, qr=True))
            artifacts.append(DeliveryArtifact(
                kind=ArtifactKind.FIELDS, label="Proxy credentials",
                fields=[
                    DeliveryField(key="server", label="Server", value=host),
                    DeliveryField(key="port", label="Port", value=str(port)),
                    DeliveryField(key="username", label="Username",
                                  value=username),
                    DeliveryField(key="password", label="Password",
                                  value=password, secret=True),
                    DeliveryField(key="plain", label="host:port:user:pass",
                                  value=f"{host}:{port}:{username}:{password}"),
                ]))
            sections.append(DeliverySection(
                protocol=account.protocol, title="Web Proxy",
                engine="webproxy", inbound_tag=ib["tag"],
                note="HTTP + SOCKS5 on your own port — one credential "
                     "pair serves both protocols",
                artifacts=artifacts))
        return DeliveryProfile(core_id=CORE_ID, sections=sections)
