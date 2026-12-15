"""VeilwayDriver — Veilway node as a first-class panel core.

Model (see backend.py for the verified daemon facts):

  * One panel inbound = one transport (``udp-obfs`` / ``ws`` / ``tls``
    / ``fronted``), the family pattern: the Cores card shows the four
    transports as chips, grants and accounts are per transport, and a
    user granted two transports holds two accounts (two node users,
    each counted once).
  * Everything quality-neutral is an install-time auto default the
    operator never sees: inbound WireGuard key, node transport key,
    upgrade cookie, random transport path, per-device keypair +
    32-byte transport secret, address pool, peer isolation rule,
    replay protection, direct (netstack) exit, decoy origin, socket
    buffer tuning at install. The inbound form exposes only quality
    knobs: transport, port, MTU, DNS, padding profile — advanced
    collapsed (listen, public host/port, path, decoy origin,
    keepalive bounds).
  * Provisioning renders the whole node document and applies it via
    the control API (atomic swap; a refusal changes nothing).
    Suspend flips the node user to ``enabled: false`` in the applied
    document — upstream drops that user's live sessions within a
    second and refuses new handshakes. Resume flips it back.
  * USAGE_ACCOUNTING folds the node's per-user lifetime counters
    (``GET /v1/users`` traffic) through the shared DeltaTracker with
    recorder-persisted baselines — counted exactly once, restart-safe
    (the node itself persists lifetime totals in its state file).
  * Delivery is a signed subscription document link
    (``veilway://doc#v1.…``, Ed25519, provider-issued device key) —
    the form the official apps import. One profile per granted
    inbound, carrying the inbound's MTU, padding bounds and
    keepalive range.

Honestly NOT claimed:
  * Multi-node: the node-agent vendor tree does not carry this
    driver yet, so Veilway inbounds run on the panel host only in v1.
  * Speed limits / device caps beyond one device per account per
    inbound (upstream speed keys exist; the panel has no per-account
    speed input to wire them to, so none is faked).
  * ``ws``/``fronted`` need the operator's web server in front
    (upstream design); the form says so and the profile points at
    the operator's public host.
  * Upstream is alpha, has had no external security review, and
    rates every transport "detectable" — the card says so.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import logging
import re
import secrets
import socket
import time
from collections.abc import AsyncIterator
from typing import Any, ClassVar

from app.cores.base import BaseCoreDriver
from app.cores.delivery import (
    ArtifactKind, DeliveryArtifact, DeliveryContext, DeliveryProfile,
    DeliverySection, resolve_delivery_host,
)
from app.cores.drivers.veilway.backend import (
    PADDING_PROFILES, STREAM_TRANSPORTS, TRANSPORTS, TRANSPORT_WIRE,
    VEILWAY_TAG, VEILWAY_VERSION, LocalVeilwayBackend, b64_key,
    new_keypair, new_secret, render_node_config,
    veilway_user_name,
)
from app.cores.exceptions import CoreError
from app.cores.stats import DeltaTracker
from app.cores.types import (
    Capability, ClientConfig, CoreFeatureCapability, CoreMetadata,
    CoreMetrics, CoreState, CoreStatus, DeviceSession,
    FeatureAvailability, HealthStatus, ListenerClaim, UsageRecord,
    UserAccount,
)

logger = logging.getLogger("zagros.cores.drivers.veilway")

CORE_ID = "veilway"

#: the default inbound a fresh install offers: the gaming preset
#: shape (udp-obfs, MTU 1320, DNS 1.1.1.1, gaming-minimal padding)
#: on a non-famous port — 443 is the preset's suggestion in the form,
#: never a silent default that could collide with a live listener.
DEFAULT_INBOUNDS: list[dict[str, Any]] = [
    {"tag": "veilway-gaming", "protocol": "udp-obfs",
     "listen": "0.0.0.0", "port": 51827, "mtu": 1320, "dns": "1.1.1.1",
     "padding_profile": "gaming-minimal",
     "transport": "udp", "security": "none"},
]

_TAG_OK = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_RESERVED_TAGS = {"all", "any", "block", "reject", "drop", "local",
                  "direct", "user", "main"}
_COOKIE_ALPHABET = ("abcdefghijklmnopqrstuvwxyz"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def gaming_preset() -> dict[str, Any]:
    """The one-tap gaming preset, as inbound-form values.

    udp-obfs (the transport proven from Iran in PUBG), MTU 1320
    (headroom for the 62-byte envelope on lossy paths), DNS 1.1.1.1,
    gaming-minimal padding + tightest keepalive, port 443 suggested
    (the form warns when it is already bound — the host-bound guard
    refuses a taken port before anything materialises).
    """
    return {"protocol": "udp-obfs", "port": 443, "mtu": 1320,
            "dns": "1.1.1.1", "padding_profile": "gaming-minimal"}


class VeilwayDriver(BaseCoreDriver):
    """Driver for the upstream Veilway node daemon."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id=CORE_ID,
        name="Veilway",
        description=(
            "Veilway (upstream node daemon, Apache-2.0, alpha "
            f"{VEILWAY_TAG}): WireGuard tunnel wrapped in Veilway's own "
            "envelope — udp-obfs for gaming, plus ws / tls / fronted "
            "stream transports. Per-user device keys and transport "
            "secrets are minted automatically; subscription delivery "
            "is a signed veilway:// profile link for the official "
            "apps. Alpha upstream with no external security review; "
            "every transport is rated detectable. Panel-host only in "
            "v1 (not yet in the node agent)."
        ),
        protocols=list(TRANSPORTS),
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.ONLINE_TRACKING,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.KEY_ROTATION,
            Capability.HOT_RELOAD,
            Capability.UDP_SUPPORT,
        },
        feature_capabilities={
            "inbound": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="Multi-inbound Veilway listeners; one transport "
                       "per inbound (udp-obfs / ws / tls / fronted), "
                       "MTU, DNS and padding profile per inbound",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="Veilway is a server-only core in this panel; "
                       "direct exit only, no outbound translation",
            ),
            "online_tracking": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="live devices from the node control API "
                       "(user/device/inbound; upstream never exposes "
                       "the device source address)",
            ),
            "multi_node": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="panel-host only in v1 — the node-agent vendor "
                       "tree does not carry the Veilway driver yet",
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
                                         "enum": list(TRANSPORTS)},
                            "listen": {"type": "string"},
                            "port": {"type": "integer",
                                     "minimum": 1, "maximum": 65535},
                            "mtu": {"type": "integer",
                                    "minimum": 1280, "maximum": 1500},
                            "dns": {"type": "string"},
                            "padding_profile": {
                                "type": "string",
                                "enum": list(PADDING_PROFILES)},
                            "host": {"type": "string"},
                            "public_port": {"type": "integer",
                                            "minimum": 1,
                                            "maximum": 65535},
                            "path": {"type": "string"},
                            "decoy_origin": {"type": "string"},
                            "keepalive_lo": {"type": "integer",
                                             "minimum": 0,
                                             "maximum": 60},
                            "keepalive_hi": {"type": "integer",
                                             "minimum": 0,
                                             "maximum": 60},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/veilway",
            "advertise_host": "",
            "release_version": VEILWAY_VERSION,
            "inbounds": [dict(ib) for ib in DEFAULT_INBOUNDS],
        },
        driver_version="1.0.0",
        homepage="https://github.com/veilway-project/veilway",
        release_repo="veilway-project/veilway",
        studio_inbounds_path="/inbounds",
        stop_when_no_inbounds=True,
    )

    def __init__(self, settings: dict[str, Any] | None = None,
                 backend: Any | None = None):
        super().__init__(settings)
        self._backend = backend or LocalVeilwayBackend(self.settings)
        self._usage = DeltaTracker()

    # ------------------------------------------------------------------ #
    # studio inbounds (quality knobs only; identity lives in state)
    # ------------------------------------------------------------------ #
    def _inbounds(self) -> list[dict[str, Any]]:
        return [self._normalize_inbound(ib)
                for ib in (self.settings.get("inbounds") or [])
                if isinstance(ib, dict) and ib.get("port")
                and str(ib.get("protocol") or "") in TRANSPORTS]

    @staticmethod
    def _normalize_inbound(ib: dict[str, Any]) -> dict[str, Any]:
        proto = str(ib.get("protocol") or "udp-obfs").lower()
        if proto not in TRANSPORTS:
            proto = "udp-obfs"
        listen = str(ib.get("listen") or "").strip()
        if not listen:
            # ws/fronted sit behind the operator's web server: loopback
            listen = "127.0.0.1" if proto in ("ws", "fronted") \
                else "0.0.0.0"
        try:
            mtu = int(ib.get("mtu") or (1320 if proto == "udp-obfs"
                                        else 1390))
        except (TypeError, ValueError):
            mtu = 1320
        profile = str(ib.get("padding_profile") or "stealth").lower()
        if profile not in PADDING_PROFILES:
            profile = "stealth"
        out: dict[str, Any] = {
            "tag": str(ib.get("tag") or ""),
            "protocol": proto,
            "listen": listen,
            "port": int(ib.get("port") or 0),
            "mtu": max(1280, min(1500, mtu)),
            "dns": str(ib.get("dns") or "1.1.1.1").strip(),
            "padding_profile": profile,
        }
        for key in ("host", "path", "decoy_origin"):
            value = str(ib.get(key) or "").strip()
            if value:
                out[key] = value
        for key in ("public_port", "keepalive_lo", "keepalive_hi"):
            try:
                value = int(ib.get(key) or 0)
            except (TypeError, ValueError):
                value = 0
            if value:
                out[key] = value
        return out

    def normalize_studio_document(self, document: dict[str, Any]) -> dict:
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") in TRANSPORTS:
                normalized = self._normalize_inbound(ib)
                for key in ("transport", "security"):
                    ib.pop(key, None)
                ib.update(normalized)
        return document

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        seen_tags: set[str] = set()
        seen_sockets: set[tuple[str, int, str]] = set()
        for raw in (document or {}).get("inbounds") or []:
            if str(raw.get("protocol") or "") not in TRANSPORTS:
                continue
            ib = self._normalize_inbound(raw)
            tag = ib["tag"]
            if not _TAG_OK.match(tag) or tag in _RESERVED_TAGS:
                errors.append(
                    f"inbound tag '{tag}' is invalid for Veilway "
                    "(lowercase letters, digits, '-' and '_', "
                    "starting with a letter or digit)")
                continue
            if tag in seen_tags:
                errors.append(f"duplicate Veilway inbound tag '{tag}'")
            seen_tags.add(tag)
            if not 1 <= ib["port"] <= 65535:
                errors.append(f"inbound '{tag}' has an invalid port")
                continue
            wire = TRANSPORT_WIRE[ib["protocol"]]
            key = (ib["listen"], ib["port"], wire)
            if key in seen_sockets:
                errors.append(
                    f"port {ib['port']}/{wire} is used by more than "
                    "one Veilway inbound")
            seen_sockets.add(key)
            try:
                dns = ipaddress.ip_address(ib["dns"])
                if dns.is_loopback or dns.is_unspecified \
                        or dns.is_multicast:
                    raise ValueError
            except ValueError:
                errors.append(
                    f"inbound '{tag}' DNS '{ib['dns']}' is not a "
                    "usable resolver address")
            lo = int(ib.get("keepalive_lo") or 0)
            hi = int(ib.get("keepalive_hi") or 0)
            if (lo or hi) and not (10 <= lo <= 50 and lo + 10 <= hi <= 60):
                errors.append(
                    f"inbound '{tag}' keepalive range must be within "
                    "10..60s with the upper bound at least 10 above "
                    "the lower")
            path = str(ib.get("path") or "")
            if path and (len(path) < 12 or not path.startswith("/")
                         or ".." in path):
                errors.append(
                    f"inbound '{tag}' path must start with '/' and be "
                    "at least 12 characters")
            decoy = str(ib.get("decoy_origin") or "")
            if decoy and not decoy.startswith("http://"):
                errors.append(
                    f"inbound '{tag}' decoy origin must be an http:// "
                    "URL of your own web server")
        return errors

    def export_config_document(self) -> dict[str, Any]:
        return {"inbounds": self._inbounds()}

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.normalize_studio_document(document)
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        self.settings["inbounds"] = [
            self._normalize_inbound(ib)
            for ib in (document or {}).get("inbounds") or []
            if str(ib.get("protocol") or "") in TRANSPORTS]
        state = self._load_state()
        self._reconcile_inbounds(state)
        self._save_state(state)
        if not self._inbounds():
            await asyncio.to_thread(self._backend.stop)
            return
        await self._apply(state)

    # ------------------------------------------------------------------ #
    # state: identity material + accounts (panel DB stays authoritative
    # for ownership; this store is what the node document renders from)
    # ------------------------------------------------------------------ #
    def _load_state(self) -> dict[str, Any]:
        state = self._backend.state_on_disk()
        state.setdefault("inbounds", {})
        state.setdefault("accounts", {})
        return state

    def _save_state(self, state: dict[str, Any]) -> None:
        self._backend.save_state(state)

    def _reconcile_inbounds(self, state: dict[str, Any]) -> None:
        """Mint/refresh per-inbound identity for the current document.

        Keys, pool, path and cookie are minted once per tag and then
        owned by state: editing quality knobs (port/MTU/DNS/padding)
        never rotates identity, so delivered profiles keep working.
        """
        wanted = {ib["tag"]: ib for ib in self._inbounds()}
        stored: dict[str, Any] = state.setdefault("inbounds", {})
        for tag in list(stored):
            if tag not in wanted:
                stored.pop(tag)
        used_octets = {int(e.get("pool_octet") or 0)
                       for e in stored.values()}
        for tag, ib in wanted.items():
            entry = stored.get(tag) or {}
            if not entry.get("private_key"):
                private, public = new_keypair()
                entry["private_key"] = private
                entry["public_key"] = public
            if not entry.get("pool_octet"):
                octet = 200
                while octet in used_octets and octet < 250:
                    octet += 1
                if octet >= 250:
                    raise CoreError(
                        "Veilway address pools exhausted (50 inbounds)")
                entry["pool_octet"] = octet
                used_octets.add(octet)
            entry["pool"] = f"10.{entry['pool_octet']}.0.1/16"
            if ib["protocol"] in STREAM_TRANSPORTS:
                if not entry.get("transport_key"):
                    private, public = new_keypair()
                    entry["transport_key"] = private
                    entry["transport_public_key"] = public
                if not entry.get("upgrade_cookie"):
                    entry["upgrade_cookie"] = "".join(
                        secrets.choice(_COOKIE_ALPHABET)
                        for _ in range(12))
                if not entry.get("tls_name"):
                    entry["tls_name"] = (
                        f"node-{secrets.token_hex(4)}.example.net")
            entry.update(ib)
            if not entry.get("path"):
                entry["path"] = (
                    f"/assets/{secrets.token_hex(6)}.js")
            stored[tag] = entry
        # devices on removed inbounds die with the inbound
        for account in (state.get("accounts") or {}).values():
            devices = account.get("devices") or {}
            for tag in list(devices):
                if tag not in wanted:
                    devices.pop(tag)

    def _render(self, state: dict[str, Any]) -> dict[str, Any]:
        inbounds = [state["inbounds"][ib["tag"]]
                    for ib in self._inbounds()
                    if ib["tag"] in state.get("inbounds", {})]
        accounts = list((state.get("accounts") or {}).values())
        decoy = ""
        if any(ib["protocol"] in STREAM_TRANSPORTS
               and not ib.get("decoy_origin") for ib in inbounds):
            decoy = self._backend.decoy_origin()
        return render_node_config(inbounds, accounts, decoy)

    async def _apply(self, state: dict[str, Any] | None = None) -> None:
        state = state if state is not None else self._load_state()
        self._reconcile_inbounds(state)
        self._save_state(state)
        config = self._render(state)
        await asyncio.to_thread(self._backend.apply_config, config)

    # ------------------------------------------------------------------ #
    # accounts
    # ------------------------------------------------------------------ #
    @staticmethod
    def _validate_account(account: UserAccount) -> None:
        if account.protocol not in TRANSPORTS:
            raise CoreError(
                f"Veilway core accepts only transports "
                f"{list(TRANSPORTS)}, got '{account.protocol}'")

    def _upsert(self, state: dict[str, Any], account: UserAccount, *,
                rotate: bool = False) -> None:
        self._reconcile_inbounds(state)
        entry = (state.get("accounts") or {}).get(account.account_id) \
            or {}
        devices: dict[str, Any] = dict(entry.get("devices") or {})
        # inbound_tags is authoritative when present (provisioning
        # sends the complete desired set for this transport); absent
        # = keep the stored grants (resume passes settings={}).
        if "inbound_tags" in account.settings:
            tags = [str(t) for t in
                    account.settings.get("inbound_tags") or []]
        else:
            tags = sorted(devices)
        granted = [ib for ib in self._inbounds()
                   if ib["tag"] in tags
                   and ib["protocol"] == account.protocol]
        if not granted:
            granted = [ib for ib in self._inbounds()
                       if ib["protocol"] == account.protocol][:1]
        wanted_tags = {ib["tag"] for ib in granted}
        for tag in list(devices):
            if tag not in wanted_tags:
                devices.pop(tag)
        for ib in granted:
            tag = ib["tag"]
            device = devices.get(tag)
            if device is None or rotate:
                private, public = new_keypair()
                device = {
                    "private_key": private,
                    "public_key": public,
                    "transport_secret": new_secret(),
                    "address": device.get("address") if device
                               else self._allocate_address(state, ib),
                }
                devices[tag] = device
            # mirror the device material into account settings so the
            # panel DB copy and the state store agree
            account.settings[f"device_{tag}"] = {
                "public_key": device["public_key"],
                "address": device["address"],
            }
        entry.update({
            "user_id": account.user_id,
            "username": account.username,
            "protocol": account.protocol,
            "enabled": bool(account.enabled),
            "veilway_name": veilway_user_name(account.account_id),
            "devices": devices,
        })
        state.setdefault("accounts", {})[account.account_id] = entry

    def _allocate_address(self, state: dict[str, Any],
                          inbound: dict[str, Any]) -> str:
        tag = inbound["tag"]
        octet = int(state["inbounds"][tag]["pool_octet"])
        used = set()
        for account in (state.get("accounts") or {}).values():
            device = (account.get("devices") or {}).get(tag)
            if device and device.get("address"):
                parts = str(device["address"]).split(".")
                if len(parts) == 4:
                    used.add(int(parts[2]) * 256 + int(parts[3]))
        offset = 2
        while offset in used:
            offset += 1
        if offset > 65534:
            raise CoreError(
                f"Veilway inbound '{tag}' address pool is exhausted")
        return f"10.{octet}.{offset // 256}.{offset % 256}"

    async def create_account(self, account: UserAccount) -> None:
        self._validate_account(account)
        state = self._load_state()
        self._upsert(state, account)
        self._save_state(state)
        await self._apply(state)

    async def update_account(self, account: UserAccount) -> None:
        await self.create_account(account)

    async def delete_account(self, account_id: str) -> None:
        state = self._load_state()
        if (state.get("accounts") or {}).pop(account_id, None) \
                is not None:
            self._save_state(state)
            self._usage.forget(account_id)
            await self._apply(state)

    async def suspend_account(self, account_id: str) -> None:
        state = self._load_state()
        entry = (state.get("accounts") or {}).get(account_id)
        if entry is None:
            return
        entry["enabled"] = False
        self._save_state(state)
        # applied document carries enabled:false — the node drops the
        # user's live sessions and refuses new handshakes itself
        await self._apply(state)

    async def resume_account(self, account: UserAccount) -> None:
        await self.create_account(
            account.model_copy(update={"enabled": True}))

    async def rotate_credentials(self, account: UserAccount) -> UserAccount:
        self._validate_account(account)
        state = self._load_state()
        self._upsert(state, account, rotate=True)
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
        for account_id in list(state.get("accounts") or {}):
            if account_id not in wanted:
                state["accounts"].pop(account_id)
                self._usage.forget(account_id)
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
            self.settings["inbounds"] = [dict(ib)
                                         for ib in DEFAULT_INBOUNDS]
        state = self._load_state()
        self._reconcile_inbounds(state)
        self._save_state(state)
        await self._apply(state)

    async def update(self, version: str | None = None) -> str:
        install = getattr(self._backend, "install_binary", None)
        if not callable(install):
            raise CoreError("veilway backend cannot self-install")
        tag = await asyncio.to_thread(install, version)
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.stop)
            await self.start()
        return str(tag)

    async def uninstall(self, purge: bool = False) -> None:
        await self.stop()
        if purge:
            import shutil
            shutil.rmtree(self._backend.work_dir, ignore_errors=True)

    async def start(self) -> None:
        if not self._inbounds():
            raise CoreError(
                "Veilway core has no inbound — create one first")
        state = self._load_state()
        self._reconcile_inbounds(state)
        self._save_state(state)
        config = self._render(state)
        await asyncio.to_thread(self._backend.write_config_file, config)
        await asyncio.to_thread(self._backend.start)
        # re-apply so a config rendered while stopped (or a decoy port
        # that moved) is exactly what runs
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
            health=HealthStatus.HEALTHY if running
                   else HealthStatus.UNKNOWN,
            core_version=version.version,
            version_reason=version.reason,
            message=None if self._inbounds()
                    else "no inbound configured yet",
            metrics=CoreMetrics(
                active_accounts=sum(1 for e in accounts.values()
                                    if e.get("enabled"))),
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    async def listener_claims(self) -> list[ListenerClaim]:
        return [
            ListenerClaim(
                core_id=CORE_ID, protocol=ib["protocol"],
                transport=TRANSPORT_WIRE[ib["protocol"]],
                address=ib["listen"], port=int(ib["port"]),
                label=ib["tag"])
            for ib in self._inbounds()
        ]

    # ------------------------------------------------------------------ #
    # usage — node per-user lifetime counters → DeltaTracker fold.
    # The node persists lifetime totals across restarts and the
    # recorder persists tracker baselines, so each byte folds once.
    # ------------------------------------------------------------------ #
    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        state = self._load_state()
        by_name = {str(e.get("veilway_name") or ""): account_id
                   for account_id, e in
                   (state.get("accounts") or {}).items()}
        counters = await asyncio.to_thread(self._backend.users_usage)
        wanted = set(account_ids) if account_ids is not None else None
        records: list[UsageRecord] = []
        for name in sorted(counters):
            account_id = by_name.get(name)
            if account_id is None:
                continue
            if wanted is not None and account_id not in wanted:
                continue
            up, down = counters[name]
            d_up, d_down = self._usage.observe(account_id, up, down)
            if d_up or d_down:
                records.append(UsageRecord(
                    core_id=CORE_ID, account_id=account_id,
                    uplink_bytes=d_up, downlink_bytes=d_down))
        return records

    async def get_online_devices(
        self, account_ids: list[str] | None = None,
    ) -> list[DeviceSession]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        state = self._load_state()
        by_name = {str(e.get("veilway_name") or ""): account_id
                   for account_id, e in
                   (state.get("accounts") or {}).items()}
        wanted = set(account_ids) if account_ids is not None else None
        sessions = await asyncio.to_thread(self._backend.sessions)
        out: list[DeviceSession] = []
        for session in sessions:
            account_id = by_name.get(str(session.get("user") or ""))
            if account_id is None:
                continue
            if wanted is not None and account_id not in wanted:
                continue
            out.append(DeviceSession(
                core_id=CORE_ID, account_id=account_id, ip=None,
                metadata={
                    "device": session.get("device"),
                    "inbound": session.get("inbound"),
                    "transport": session.get("transport"),
                    "handshake_age_secs":
                        session.get("handshake_age_secs"),
                    "flows": session.get("flows"),
                }))
        return out

    # ------------------------------------------------------------------ #
    # delivery — signed subscription document (veilway://doc#v1.…)
    # ------------------------------------------------------------------ #
    def _signing_key(self, state: dict[str, Any]) -> tuple[bytes, bytes]:
        """(seed, public) Ed25519 provider key, minted once in state."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives import serialization

        seed_b64 = str(state.get("signing_private") or "")
        if seed_b64:
            seed = base64.b64decode(seed_b64)
        else:
            seed = secrets.token_bytes(32)
            state["signing_private"] = b64_key(seed)
            self._save_state(state)
        private = Ed25519PrivateKey.from_private_bytes(seed)
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw)
        return seed, public

    def _granted_inbounds(self, account: UserAccount,
                          state: dict[str, Any]) -> list[dict[str, Any]]:
        entry = (state.get("accounts") or {}).get(account.account_id)
        devices = (entry or {}).get("devices") or {}
        inbounds = [ib for ib in self._inbounds() if ib["tag"] in devices]
        if inbounds:
            return inbounds
        tags = account.settings.get("inbound_tags") or []
        granted = [ib for ib in self._inbounds()
                   if ib["tag"] in tags
                   and ib["protocol"] == account.protocol]
        return granted or [ib for ib in self._inbounds()
                           if ib["protocol"] == account.protocol][:1]

    @staticmethod
    def _dial_ip(host: str) -> str:
        """Profile endpoints/candidates carry IP addresses only."""
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        try:
            return socket.gethostbyname(host)
        except OSError as exc:
            raise CoreError(
                f"Veilway profile needs an IP address for '{host}' "
                f"and it does not resolve: {exc}") from exc

    def _profile_for(self, account: UserAccount, inbound: dict[str, Any],
                     state: dict[str, Any],
                     context: DeliveryContext | None) -> dict[str, Any]:
        tag = inbound["tag"]
        stored = (state.get("inbounds") or {}).get(tag) or {}
        entry = (state.get("accounts") or {}).get(account.account_id)
        device = ((entry or {}).get("devices") or {}).get(tag)
        if not stored.get("public_key") or not device:
            raise CoreError(
                f"veilway account {account.account_id} is not "
                f"provisioned on inbound '{tag}'")
        proto = inbound["protocol"]
        host = resolve_delivery_host(
            self.settings.get("advertise_host"), context,
            fallback=inbound["listen"])
        wide, normal, lo, hi = PADDING_PROFILES[inbound["padding_profile"]]
        lo = int(inbound.get("keepalive_lo") or lo)
        hi = int(inbound.get("keepalive_hi") or hi)
        profile: dict[str, Any] = {
            "type": "veilway",
            "id": tag,
            "name": f"Veilway {proto}",
            "inbound_public_key": stored["public_key"],
            "device": {
                "public_key": device["public_key"],
                "private_key": device["private_key"],
                "transport_secrets": [device["transport_secret"]],
                "addresses": [device["address"]],
            },
            "gateways": [f"10.{stored['pool_octet']}.0.1"],
            "mtu": int(inbound["mtu"]),
            "padding": {"wide_max": wide, "normal_max": normal,
                        "keepalive": [lo, hi]},
            "exits": [{"tag": "main", "name": "Direct"}],
        }
        if proto in STREAM_TRANSPORTS:
            profile["transport_public_key"] = \
                stored["transport_public_key"]
        if proto == "udp-obfs":
            if not host:
                raise CoreError(
                    "Veilway client config requires "
                    "settings.advertise_host")
            profile["transports"] = [{
                "type": "udp-obfs",
                "endpoints": [f"{self._dial_ip(host)}:{inbound['port']}"],
            }]
        elif proto == "tls":
            if not host:
                raise CoreError(
                    "Veilway client config requires "
                    "settings.advertise_host")
            pin = None
            if self._backend.is_running():
                pin = self._backend.tls_pin(tag)
            if not pin:
                raise CoreError(
                    "Veilway tls profile needs the running node's "
                    "certificate pin — start the core first")
            name = str(inbound.get("host") or stored.get("tls_name")
                       or "")
            profile["transports"] = [{
                "type": "tls",
                "path": stored["path"],
                "candidates": [{
                    "address": f"{self._dial_ip(host)}:{inbound['port']}",
                    "sni": name,
                    "host": name,
                    "pins": [pin],
                    "self_signed": True,
                }],
            }]
        else:  # ws / fronted — candidate is the operator's web server
            public_host = str(inbound.get("host") or "")
            if not public_host and host:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    public_host = host
            if not public_host:
                raise CoreError(
                    f"Veilway {proto} profile needs the public host "
                    "of your web server (inbound advanced field "
                    "'host') — this transport sits behind it")
            dial = host or public_host
            public_port = int(inbound.get("public_port") or 443)
            profile["transports"] = [{
                "type": proto,
                "path": stored["path"],
                "candidates": [{
                    "address": f"{self._dial_ip(dial)}:{public_port}",
                    "sni": public_host,
                    "host": public_host,
                }],
            }]
        return profile

    def _document_link(self, account: UserAccount,
                       inbounds: list[dict[str, Any]],
                       state: dict[str, Any],
                       context: DeliveryContext | None) -> str:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        seed, public = self._signing_key(state)
        now = int(time.time())
        payload = {
            "v": 1,
            "subscription_id": "vw-" + hashlib.sha256(
                account.account_id.encode()).hexdigest()[:20],
            "serial": now,
            "issued_at": now,
            "expires_at": now + 30 * 86400,
            "signing_keys": [b64_key(public)],
            "provider": {"name": (context.brand if context else None)
                         or "Veilway"},
            "profiles": [self._profile_for(account, ib, state, context)
                         for ib in inbounds],
        }
        header = {"alg": "EdDSA", "typ": "veilway-sub+jws",
                  "kid": _b64url(hashlib.sha256(public).digest()[:8])}
        head_b64 = _b64url(json.dumps(
            header, separators=(",", ":")).encode())
        body_b64 = _b64url(json.dumps(
            payload, separators=(",", ":")).encode())
        signature = Ed25519PrivateKey.from_private_bytes(seed).sign(
            f"{head_b64}.{body_b64}".encode())
        return (f"veilway://doc#v1.{_b64url(public)}.{head_b64}."
                f"{body_b64}.{_b64url(signature)}")

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
    ) -> ClientConfig:
        state = self._load_state()
        self._reconcile_inbounds(state)
        inbounds = self._granted_inbounds(account, state)
        if not inbounds:
            raise CoreError(
                "Veilway core has no inbound to build a config for")
        context = node if isinstance(node, DeliveryContext) else None
        link = self._document_link(account, inbounds, state, context)
        return ClientConfig(
            core_id=CORE_ID, protocol=account.protocol,
            engine="veilway",
            payload={"format": "share-url", "url": link,
                     "server": resolve_delivery_host(
                         self.settings.get("advertise_host"), context,
                         fallback=inbounds[0]["listen"]),
                     "port": int(inbounds[0]["port"])},
            display_name=f"Veilway {account.protocol}",
            inbound_tag=inbounds[0]["tag"],
        )

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None,
    ) -> list[ClientConfig]:
        # one signed document carries every granted inbound profile
        return [await self.build_client_config(account, node)]

    async def describe_delivery(
        self, account: UserAccount, context: DeliveryContext | None = None,
    ) -> DeliveryProfile:
        state = self._load_state()
        self._reconcile_inbounds(state)
        inbounds = self._granted_inbounds(account, state)
        if not inbounds:
            raise CoreError(
                "Veilway core has no inbound to build a config for")
        link = self._document_link(account, inbounds, state, context)
        sections = []
        for ib in inbounds:
            note = ("Import this link in the Veilway app. It carries "
                    "your device key — do not share it.")
            if ib["protocol"] in ("ws", "fronted"):
                note += (f" The {ib['protocol']} transport reaches "
                         "the node through the operator's web server.")
            sections.append(DeliverySection(
                protocol=account.protocol,
                title=f"Veilway {ib['protocol']}",
                engine="veilway", inbound_tag=ib["tag"],
                transport=TRANSPORT_WIRE[ib["protocol"]],
                note=note,
                artifacts=[DeliveryArtifact(
                    kind=ArtifactKind.LINK,
                    label="Veilway profile link",
                    content=link, qr=False)],
            ))
        return DeliveryProfile(core_id=CORE_ID, sections=sections)
