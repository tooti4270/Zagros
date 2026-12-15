"""Hysteria2ApernetDriver — standalone apernet Hysteria2 core.

Deliberately a SEPARATE core from sing-box's built-in ``hysteria2``
protocol (which stays untouched — the operator's gaming inbound lives there):
the official apernet daemon brings external HTTP auth (users live in
the panel), the Traffic Stats API and native ``POST /kick``, so
suspending one user cuts their live session immediately WITHOUT
restarting the process or dropping anyone else — the one operational
gap the sing-box core cannot close. The panel labels the two apart
everywhere: this core is "Hysteria2 · apernet", sing-box inbounds
keep their sing-box labelling.

Real capabilities used:
  * **User management** = the panel account store the loopback auth
    callback answers from; create/update/suspend/delete touch only
    that store (plus a kick where a live session must die).
  * **USAGE_ACCOUNTING** = per-inbound ``GET /traffic`` cumulative
    counters folded through the shared DeltaTracker per
    (inbound, account) — counted exactly once; recorder-persisted
    baselines make panel restarts safe, daemon restarts reset-safe.
  * **ONLINE_TRACKING** = ``GET /online`` connection counts per
    account, with the source IP the auth callback last saw (never
    fabricated: no auth seen, no IP).
  * **Delivery** = ``hy2://`` link (sni / obfs / insecure params) —
    the same link shape sing-box Hysteria2 delivers, so subscription
    clash-meta / sing-box rendering works unchanged.

Honestly NOT claimed:
  * Node support in v1 — panel-host only, like Veilway/Web Proxy;
    the node-agent allowlist does not carry this core yet and
    game-node is never force-updated for it.
  * Outbound/routing translation — server-only core, direct exit.
  * Per-user speed caps — bandwidth knobs are per-inbound (the
    upstream server-wide advertise), not per account.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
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
from app.cores.drivers.hysteria2_apernet.backend import (
    HY2_VERSION,
    LocalHysteria2Backend,
    build_hy2_link,
)

logger = logging.getLogger("zagros.cores.drivers.hysteria2_apernet")

CORE_ID = "hysteria2-apernet"
_TAG_OK = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_HOST_OK = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]{2,63}$")

DEFAULT_INBOUNDS: list[dict[str, Any]] = [
    {"tag": "hy2-apernet-443", "protocol": "hysteria2",
     "listen": "0.0.0.0", "port": 443, "sni": "www.bing.com",
     "cert_mode": "self-signed", "obfs_mode": "salamander",
     "up_mbps": 0, "down_mbps": 0,
     "masquerade": "https://www.bing.com"},
]


def gaming_preset() -> dict[str, Any]:
    """The one-tap gaming preset, as inbound-form values.

    Mirrors the operator's proven Hysteria setup: UDP 443, salamander obfs on,
    NO bandwidth caps (caps hurt brutal congestion control on lossy
    paths), masquerade face on. The form's collision guard refuses
    443 while another core (e.g. sing-box Hysteria2) already holds
    it — the preset never steals a live port.
    """
    return {"protocol": "hysteria2", "port": 443,
            "sni": "www.bing.com", "cert_mode": "self-signed",
            "obfs_mode": "salamander", "up_mbps": 0, "down_mbps": 0,
            "masquerade": "https://www.bing.com"}


class Hysteria2ApernetDriver(BaseCoreDriver):
    """Driver for the upstream apernet Hysteria2 daemon."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id=CORE_ID,
        name="Hysteria2 · apernet",
        description=(
            "Standalone Hysteria2 (official apernet daemon, MIT, "
            f"v{HY2_VERSION}) — separate from sing-box's built-in "
            "Hysteria2. Users live in the panel (external HTTP auth), "
            "traffic accounting is exact from the Traffic Stats API, "
            "and suspending a user kicks their live session natively "
            "without restarting anyone else. Salamander obfs, "
            "masquerade face and optional bandwidth caps per inbound; "
            "hy2:// delivery for every client app. Panel-host only "
            "in v1 (not yet in the node agent)."
        ),
        protocols=["hysteria2"],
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
                detail="Multi-inbound apernet Hysteria2 listeners (QUIC/UDP), one daemon per inbound",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="Hysteria2 (apernet) is a server-only core in this panel; direct exit only",
            ),
            "online_tracking": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="Live connection counts from the Traffic Stats API; source IP from the auth callback",
            ),
            "multi_node": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="panel-host only in v1 — the node-agent allowlist does not carry this core yet",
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
                                         "enum": ["hysteria2"]},
                            "listen": {"type": "string"},
                            "port": {"type": "integer",
                                     "minimum": 1, "maximum": 65535},
                            "sni": {"type": "string"},
                            "cert_mode": {"type": "string",
                                          "enum": ["self-signed", "custom"]},
                            "certificate_path": {"type": "string"},
                            "certificate_key_path": {"type": "string"},
                            "obfs_mode": {"type": "string",
                                          "enum": ["salamander", "none"]},
                            "up_mbps": {"type": "integer", "minimum": 0},
                            "down_mbps": {"type": "integer", "minimum": 0},
                            "masquerade": {"type": "string"},
                            "port_hopping": {"type": "string"},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/hysteria2-apernet",
            "advertise_host": "",
            "release_version": HY2_VERSION,
            "inbounds": [dict(ib) for ib in DEFAULT_INBOUNDS],
        },
        driver_version="1.0.0",
        homepage="https://github.com/apernet/hysteria",
        release_repo="apernet/hysteria",
        studio_inbounds_path="/inbounds",
        stop_when_no_inbounds=True,
    )

    def __init__(self, settings: dict[str, Any] | None = None,
                 backend: Any | None = None):
        super().__init__(settings)
        self._backend = backend or LocalHysteria2Backend(self.settings)
        self._usage = DeltaTracker()

    # ------------------------------------------------------------------ #
    # studio inbounds (quality knobs only; identity lives in state)
    # ------------------------------------------------------------------ #
    def _inbounds(self) -> list[dict[str, Any]]:
        return [self._normalize_inbound(ib)
                for ib in (self.settings.get("inbounds") or [])
                if isinstance(ib, dict) and ib.get("port")
                and str(ib.get("protocol") or "") == "hysteria2"]

    @staticmethod
    def _normalize_inbound(ib: dict[str, Any]) -> dict[str, Any]:
        def _int(key: str) -> int:
            try:
                return max(0, int(ib.get(key) or 0))
            except (TypeError, ValueError):
                return 0

        cert_mode = str(ib.get("cert_mode") or "self-signed").lower()
        if cert_mode not in ("self-signed", "custom"):
            cert_mode = "self-signed"
        obfs_mode = str(ib.get("obfs_mode") or "salamander").lower()
        if obfs_mode not in ("salamander", "none"):
            obfs_mode = "salamander"
        out: dict[str, Any] = {
            "tag": str(ib.get("tag") or ""),
            "protocol": "hysteria2",
            "listen": str(ib.get("listen") or "0.0.0.0").strip()
                      or "0.0.0.0",
            "port": _int("port"),
            "sni": str(ib.get("sni") or "www.bing.com").strip()
                   or "www.bing.com",
            "cert_mode": cert_mode,
            "obfs_mode": obfs_mode,
            "up_mbps": _int("up_mbps"),
            "down_mbps": _int("down_mbps"),
            "masquerade": str(ib.get("masquerade") or "").strip(),
            # Optional port-hopping range ("20000-30000" / "8443,9000-9010"):
            # emitted as mport= only when set; the operator owns the
            # server-side UDP redirect for the range.
            "port_hopping": str(ib.get("port_hopping")
                                or ib.get("mport") or "").strip(),
        }
        if cert_mode == "custom":
            out["certificate_path"] = str(
                ib.get("certificate_path") or "").strip()
            out["certificate_key_path"] = str(
                ib.get("certificate_key_path") or "").strip()
        # an operator-supplied obfs password rides the document once,
        # then moves into state identity (blank = keep/auto)
        if ib.get("obfs"):
            out["obfs"] = str(ib["obfs"])
        if out["port_hopping"] and not re.fullmatch(
                r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*",
                out["port_hopping"]):
            raise CoreError(
                f"hysteria2 inbound '{out['tag']}': port_hopping "
                f"{out['port_hopping']!r} is not a port range "
                "(e.g. 20000-30000)")
        return out

    def normalize_studio_document(self, document: dict[str, Any]) -> dict:
        for ib in (document or {}).get("inbounds") or []:
            if str(ib.get("protocol") or "") == "hysteria2":
                normalized = self._normalize_inbound(ib)
                for key in ("transport", "security"):
                    ib.pop(key, None)
                ib.update(normalized)
        return document

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        seen_tags: set[str] = set()
        seen_sockets: set[tuple[str, int]] = set()
        for raw in (document or {}).get("inbounds") or []:
            if str(raw.get("protocol") or "") != "hysteria2":
                continue
            ib = self._normalize_inbound(raw)
            tag = ib["tag"]
            if not _TAG_OK.match(tag):
                errors.append(
                    f"inbound tag '{tag}' is invalid for Hysteria2 "
                    "(apernet) (lowercase letters, digits, '-' and "
                    "'_', starting with a letter or digit)")
                continue
            if tag in seen_tags:
                errors.append(f"duplicate Hysteria2 (apernet) inbound "
                              f"tag '{tag}'")
            seen_tags.add(tag)
            if not 1 <= ib["port"] <= 65535:
                errors.append(f"inbound '{tag}' has an invalid port")
                continue
            key = (ib["listen"], ib["port"])
            if key in seen_sockets:
                errors.append(
                    f"port {ib['port']}/udp is used by more than one "
                    "Hysteria2 (apernet) inbound")
            seen_sockets.add(key)
            sni = ib["sni"]
            try:
                ipaddress.ip_address(sni)
                errors.append(
                    f"inbound '{tag}': SNI must be a DNS name, not an "
                    "IP literal (an IP can never be a TLS SNI)")
            except ValueError:
                if not _HOST_OK.match(sni.lower()):
                    errors.append(
                        f"inbound '{tag}': SNI '{sni}' is not a valid "
                        "DNS name")
            if ib["cert_mode"] == "custom":
                if not ib.get("certificate_path") \
                        or not ib.get("certificate_key_path"):
                    errors.append(
                        f"inbound '{tag}': custom certificate mode "
                        "needs both certificate and key file paths")
                else:
                    from app.studio.certs import validate_pem_pair_paths
                    try:
                        validate_pem_pair_paths(
                            ib["certificate_path"],
                            ib["certificate_key_path"],
                            context=f"inbound '{tag}'")
                    except Exception as exc:  # noqa: BLE001
                        errors.append(str(exc))
            masq = ib["masquerade"]
            if masq and not masq.startswith(("https://", "http://")):
                errors.append(
                    f"inbound '{tag}': masquerade must be an http(s) "
                    "URL (or blank to disable)")
            for field in ("up_mbps", "down_mbps"):
                if ib[field] > 100_000:
                    errors.append(
                        f"inbound '{tag}': {field} is implausibly "
                        "large (Mbps)")
        return errors

    def export_config_document(self) -> dict[str, Any]:
        state = self._backend.state_on_disk()
        identities = state.get("inbounds") or {}
        out = []
        for ib in self._inbounds():
            row = {k: v for k, v in ib.items() if k != "obfs"}
            # the obfs password itself never leaves in the document;
            # the form shows blank = keep/auto, this flag says one
            # is already minted
            row["has_obfs"] = bool(
                (identities.get(ib["tag"]) or {}).get("obfs_password"))
            out.append(row)
        return {"inbounds": out}

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.normalize_studio_document(document)
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        inbounds = [self._normalize_inbound(ib)
                    for ib in (document or {}).get("inbounds") or []
                    if str(ib.get("protocol") or "") == "hysteria2"]
        # operator-supplied obfs passwords move into state identity;
        # the stored document/settings never carry the secret
        state = self._load_state()
        for ib in inbounds:
            supplied = ib.pop("obfs", "")
            if supplied:
                identity = (state.setdefault("inbounds", {})
                            .setdefault(ib["tag"], {}))
                identity["obfs_password"] = supplied
        self.settings["inbounds"] = inbounds
        self._save_state(state)
        if not inbounds:
            await asyncio.to_thread(self._backend.stop)
            return
        if await asyncio.to_thread(self._backend.is_running):
            await self._reconcile(state)

    # ------------------------------------------------------------------ #
    # state + accounts (auth store; no daemon restart on user changes)
    # ------------------------------------------------------------------ #
    def _load_state(self) -> dict[str, Any]:
        state = self._backend.state_on_disk()
        state.setdefault("inbounds", {})
        state.setdefault("accounts", {})
        return state

    def _save_state(self, state: dict[str, Any]) -> None:
        self._backend.save_state(state)

    async def _reconcile(self, state: dict[str, Any] | None = None) -> None:
        state = state if state is not None else self._load_state()
        inbounds = self._inbounds()
        state = await asyncio.to_thread(
            self._backend.reconcile, inbounds, state)
        self._save_state(state)

    @staticmethod
    def _ensure_password(account: UserAccount) -> str:
        password = str(account.settings.get("password") or "")
        if not password:
            password = secrets.token_urlsafe(24)
            account.settings["password"] = password
        return password

    @staticmethod
    def _validate_account(account: UserAccount) -> None:
        if account.protocol != "hysteria2":
            raise CoreError(
                f"Hysteria2 (apernet) core cannot provision protocol "
                f"'{account.protocol}'")

    def _upsert(self, state: dict[str, Any], account: UserAccount) -> None:
        state.setdefault("accounts", {})[account.account_id] = {
            "password": self._ensure_password(account),
            "enabled": bool(account.enabled),
            "inbound_tags": list(account.settings.get("inbound_tags")
                                 or []),
        }

    async def _kick(self, account_ids: list[str]) -> None:
        """Best-effort native kick on every running inbound."""
        if not account_ids:
            return
        if not await asyncio.to_thread(self._backend.is_running):
            return
        for ib in self._inbounds():
            try:
                await asyncio.to_thread(
                    self._backend.kick, ib["tag"], account_ids)
            except CoreError as exc:
                logger.warning("hysteria2-apernet kick on %s failed: %s",
                               ib["tag"], exc)

    async def create_account(self, account: UserAccount) -> None:
        self._validate_account(account)
        state = self._load_state()
        previous = (state.get("accounts") or {}).get(account.account_id)
        self._upsert(state, account)
        self._save_state(state)
        # a credential/enablement change must kill sessions minted
        # under the old facts, exactly like suspend does
        if previous and (previous.get("password")
                         != state["accounts"][account.account_id]["password"]
                         or (previous.get("enabled", True)
                             and not account.enabled)):
            await self._kick([account.account_id])

    async def update_account(self, account: UserAccount) -> None:
        await self.create_account(account)

    async def delete_account(self, account_id: str) -> None:
        state = self._load_state()
        if (state.get("accounts") or {}).pop(account_id, None) is not None:
            self._save_state(state)
        for ib in self._inbounds():
            self._usage.forget((ib["tag"], account_id))
        await self._kick([account_id])

    async def suspend_account(self, account_id: str) -> None:
        state = self._load_state()
        entry = (state.get("accounts") or {}).get(account_id)
        if entry is not None:
            entry["enabled"] = False
            self._save_state(state)
        # native kick: the live session dies now, other users on the
        # same daemon keep flowing (no restart anywhere)
        await self._kick([account_id])

    async def resume_account(self, account: UserAccount) -> None:
        account.enabled = True
        await self.create_account(account)

    async def rotate_credentials(self, account: UserAccount) -> UserAccount:
        account.settings["password"] = secrets.token_urlsafe(24)
        await self.create_account(account)
        await self._kick([account.account_id])
        return account

    async def sync_accounts(self, accounts: list[UserAccount]) -> None:
        state = self._load_state()
        previous = dict(state.get("accounts") or {})
        state["accounts"] = {}
        for account in accounts:
            self._validate_account(account)
            self._upsert(state, account)
        self._save_state(state)
        kicked = [
            account_id for account_id, old in previous.items()
            if account_id not in state["accounts"]
            or not state["accounts"][account_id].get("enabled", True)
            and old.get("enabled", True)
            or state["accounts"].get(account_id, {}).get("password")
            != old.get("password")]
        await self._kick(sorted(set(kicked)))

    def account_teardown_capability(self) -> str:
        return "targeted"  # delete/suspend kick live sessions natively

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

    async def update(self, version: str | None = None) -> str:
        install = getattr(self._backend, "install_binary", None)
        if not callable(install):
            raise CoreError("hysteria2-apernet backend cannot self-install")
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
                "Hysteria2 (apernet) core has no inbound — create one first")
        await self._reconcile()

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        version = await self.version()
        return CoreStatus(
            core_id=CORE_ID,
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=HealthStatus.HEALTHY if running
                   else HealthStatus.UNKNOWN,
            core_version=version.version,
            version_reason=version.reason,
            message=None if self._inbounds()
                    else "no inbound configured yet",
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    async def listener_claims(self) -> list[ListenerClaim]:
        return [
            ListenerClaim(
                core_id=CORE_ID, protocol="hysteria2", transport="udp",
                address=ib["listen"], port=int(ib["port"]),
                label=ib["tag"])
            for ib in self._inbounds()
        ]

    # ------------------------------------------------------------------ #
    # usage + online (per (inbound, account); Traffic Stats API)
    # ------------------------------------------------------------------ #
    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        wanted = set(account_ids) if account_ids is not None else None
        records: list[UsageRecord] = []
        for ib in self._inbounds():
            tag = ib["tag"]
            try:
                counters = await asyncio.to_thread(
                    self._backend.fetch_traffic, tag)
            except CoreError:
                continue
            for account_id in sorted(counters):
                if wanted is not None and account_id not in wanted:
                    continue
                up, down = counters[account_id]
                d_up, d_down = self._usage.observe(
                    (tag, account_id), up, down)
                if d_up or d_down:
                    records.append(UsageRecord(
                        core_id=CORE_ID, account_id=account_id,
                        uplink_bytes=d_up, downlink_bytes=d_down))
        return records

    # ---- fold persistence: recorder keys are account-id strings ---- #
    # The tracker itself keys by (tag, account_id); the base-class
    # snapshot filters those tuples against the recorder's string id
    # list and would persist nothing. Mirror the webproxy contract:
    # one "::hy2::<tag>" sub-cursor per inbound plus the per-account
    # sum the recorder's rewind bookkeeping expects.
    _BASELINE_KEY_INFIX = "::hy2::"

    def usage_tracker_snapshot(
        self, account_ids: list[str] | None = None,
    ) -> dict[str, tuple[int, int]]:
        wanted = set(account_ids) if account_ids is not None else None
        out: dict[str, tuple[int, int]] = {}
        per_account: dict[str, tuple[int, int]] = {}
        for (tag, account_id), (up, down) in \
                self._usage.baseline_snapshot().items():
            if wanted is not None and account_id not in wanted:
                continue
            out[f"{account_id}{self._BASELINE_KEY_INFIX}{tag}"] = (up, down)
            sum_up, sum_down = per_account.get(account_id, (0, 0))
            per_account[account_id] = (sum_up + up, sum_down + down)
        out.update(per_account)
        return out

    def restore_usage_baselines(self, baselines: dict) -> None:
        restored: dict[tuple[str, str], tuple[int, int]] = {}
        for key, totals in (baselines or {}).items():
            key = str(key)
            if self._BASELINE_KEY_INFIX not in key:
                continue  # per-account sum row: sub-cursors carry truth
            account_id, _, tag = key.partition(self._BASELINE_KEY_INFIX)
            if account_id and tag:
                restored[(tag, account_id)] = (
                    int(totals[0]), int(totals[1]))
        if restored:
            self._usage.restore(restored)

    async def get_online_devices(
        self, account_ids: list[str] | None = None,
    ) -> list[DeviceSession]:
        if not await asyncio.to_thread(self._backend.is_running):
            return []
        wanted = set(account_ids) if account_ids is not None else None
        sessions: dict[str, int] = {}
        for ib in self._inbounds():
            try:
                online = await asyncio.to_thread(
                    self._backend.fetch_online, ib["tag"])
            except CoreError:
                continue
            for account_id, count in online.items():
                sessions[account_id] = sessions.get(account_id, 0) + count
        out: list[DeviceSession] = []
        for account_id in sorted(sessions):
            if wanted is not None and account_id not in wanted:
                continue
            count = sessions[account_id]
            if count > 0:
                out.append(DeviceSession(
                    core_id=CORE_ID, account_id=account_id,
                    ip=self._backend.last_auth_ip(account_id),
                    metadata={"sessions": count}))
        return out

    # ------------------------------------------------------------------ #
    # client config / delivery — hy2:// per granted inbound
    # ------------------------------------------------------------------ #
    def _granted_inbounds(self, account: UserAccount) -> list[dict[str, Any]]:
        tags = account.settings.get("inbound_tags") or []
        inbounds = self._inbounds()
        if tags:
            granted = [ib for ib in inbounds if ib["tag"] in tags]
            if granted:
                return granted
        return inbounds

    def _link_for(self, account: UserAccount, inbound: dict[str, Any],
                  host: str, state: dict[str, Any]) -> str:
        identity = (state.get("inbounds") or {}).get(inbound["tag"]) or {}
        obfs_password = ""
        if inbound["obfs_mode"] == "salamander":
            obfs_password = str(identity.get("obfs_password") or "")
            if not obfs_password:
                raise CoreError(
                    f"Hysteria2 (apernet) inbound '{inbound['tag']}' "
                    "has no obfs password minted yet — start the core "
                    "once so identity materialises")
        return build_hy2_link(
            password=self._ensure_password(account), host=host,
            port=int(inbound["port"]), sni=inbound["sni"],
            obfs_password=obfs_password,
            insecure=inbound["cert_mode"] == "self-signed",
            mport=str(inbound.get("port_hopping") or inbound.get("mport") or ""),
            up_mbps=int(inbound.get("up_mbps") or 0),
            down_mbps=int(inbound.get("down_mbps") or 0),
            remark=f"Hysteria2 apernet · {inbound['tag']}")

    def _host_for(self, inbound: dict[str, Any], context: Any | None) -> str:
        from app.cores.delivery import resolve_delivery_host

        host = resolve_delivery_host(
            self.settings.get("advertise_host"), context,
            fallback=inbound.get("listen"))
        if not host:
            raise CoreError(
                "Hysteria2 (apernet) client config requires a public "
                "host (core advertise_host or subscription host)")
        return host

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
    ) -> ClientConfig:
        inbounds = self._granted_inbounds(account)
        if not inbounds:
            raise CoreError(
                "Hysteria2 (apernet) core has no inbound to build a "
                "config for")
        inbound = inbounds[0]
        host = self._host_for(inbound, None)
        state = self._load_state()
        return ClientConfig(
            core_id=CORE_ID, protocol="hysteria2", engine="hysteria2",
            payload={"format": "share-url",
                     "url": self._link_for(account, inbound, host, state),
                     "server": host, "port": int(inbound["port"]),
                     "password": str(account.settings.get("password")
                                     or "")},
            display_name="Hysteria2 · apernet",
            inbound_tag=inbound["tag"],
        )

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None,
    ) -> list[ClientConfig]:
        state = self._load_state()
        items: list[ClientConfig] = []
        for inbound in self._granted_inbounds(account):
            host = self._host_for(inbound, None)
            items.append(ClientConfig(
                core_id=CORE_ID, protocol="hysteria2", engine="hysteria2",
                payload={"format": "share-url",
                         "url": self._link_for(account, inbound, host,
                                               state),
                         "server": host, "port": int(inbound["port"]),
                         "password": str(account.settings.get("password")
                                         or "")},
                display_name="Hysteria2 · apernet",
                inbound_tag=inbound["tag"]))
        return items

    async def describe_delivery(
        self, account: UserAccount, context: Any | None = None,
    ) -> Any:
        from app.cores.delivery import (
            ArtifactKind,
            DeliveryArtifact,
            DeliveryField,
            DeliveryProfile,
            DeliverySection,
        )

        state = self._load_state()
        profile = DeliveryProfile(core_id=CORE_ID)
        for inbound in self._granted_inbounds(account):
            host = self._host_for(inbound, context)
            link = self._link_for(account, inbound, host, state)
            profile.sections.append(DeliverySection(
                protocol="hysteria2",
                title=f"Hysteria2 · apernet · {inbound['tag']}",
                engine="hysteria2",
                inbound_tag=inbound["tag"],
                transport="udp",
                note=("Official apernet Hysteria2 — import in Hiddify, "
                      "v2rayNG, Streisand or any Hysteria2 client. "
                      "Suspending this user kicks the live session "
                      "without disturbing anyone else."),
                artifacts=[
                    DeliveryArtifact(
                        kind=ArtifactKind.LINK,
                        label=f"Hysteria2 apernet · {inbound['tag']}",
                        content=link, qr=True),
                    DeliveryArtifact(
                        kind=ArtifactKind.FIELDS,
                        label="Manual entry",
                        fields=[
                            DeliveryField(key="server", label="Server",
                                          value=host),
                            DeliveryField(key="port", label="Port",
                                          value=str(inbound["port"])),
                            DeliveryField(
                                key="password", label="Password",
                                value=str(account.settings.get("password")
                                          or ""), secret=True),
                            DeliveryField(key="sni", label="SNI",
                                          value=inbound["sni"]),
                        ]),
                ],
            ))
        if not profile.sections:
            raise CoreError(
                "Hysteria2 (apernet) core has no inbound to deliver")
        return profile
