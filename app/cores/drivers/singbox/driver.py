"""SingBoxDriver — sing-box as a first-class panel core.

Reality of sing-box (and how this driver deals with it):
  * no user-management API → users are rendered into the JSON config and the
    process restarts (sub-second, stateless); the driver owns desired state.
  * per-user traffic stats ARE available through the experimental v2ray API
    (StatsService, enabled by the driver) → honest USAGE_ACCOUNTING with
    cumulative-counter deltas; online detection uses the documented
    counter-delta heuristic (the same technique 3x-ui/x-ui panels use for
    hysteria). If the binary was built without v2ray_api, the core degrades
    gracefully (DEGRADED health, explicit error) — nothing is faked.
  * excellent native routing/process/geosite + the richest outbound set of any
    core (wireguard/hysteria2/tuic/shadowsocks native) → the panel's prime
    *chain target* and outbound Swiss-army-knife.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import copy
import logging
import os
import secrets
from collections.abc import AsyncIterator
from typing import Any, ClassVar

logger = logging.getLogger("zagros.cores.drivers.singbox")

from app.cores.outbounds.stream_render import singbox_tls_and_transport
from app.cores.base import BaseCoreDriver
from app.cores.exceptions import CoreError
from app.cores.stats import DeltaTracker
from app.cores.outbounds.model import Outbound, OutboundKind, TranslatedOutbound, UnsupportedOutbound
from app.cores.routing.model import (
    RouteContext,
    RoutingRule,
    RuleAction,
    TranslatedRoute,
    UnsupportedRule,
)
from app.cores.types import (
    Capability,
    ChainEndpoint,
    ClientConfig,
    CoreMetadata,
    CoreState,
    CoreStatus,
    DeviceSession,
    HealthStatus,
    ListenerClaim,
    UsageRecord,
    UserAccount,
)

_INBOUND_KEYS: dict[str, set[str]] = {
    "vless": {"id", "flow"},
    "vmess": {"id"},
    "trojan": {"password"},
    "shadowsocks": {"password"},
    # consolidated cores: the standalone hysteria2/tuic engines
    # folded into sing-box — the protocols are served natively, so account
    # management, usage accounting and delivery live here now.
    "hysteria2": {"password"},
    "tuic": {"uuid", "password"},
    # per-user listeners the wizard could already CREATE but nobody could be
    # assigned to ("Protocol 'anytls' is not supported by the sing-box
    # core"): anytls users are {name, password}; naive/socks/http/mixed users
    # are {username, password} — all are real per-user identities in the
    # sing-box inbound structs, so accounting/delivery work like the rest.
    "anytls": {"password"},
    # ShadowTLS v3: the account password is the OUTER per-user password;
    # the inner Shadowsocks user password is derived from it (see _shadowtls_pair).
    "shadowtls": {"password"},
    # Snell v5 (sing-box >= 1.14): the account password is the per-user
    # userkey; the inbound carries the shared server PSK (wizard field).
    "snell": {"password"},
    "naive": {"username", "password"},
    "socks": {"username", "password"},
    "http": {"username", "password"},
    "mixed": {"username", "password"},
}
_PROTOCOLS = set(_INBOUND_KEYS)
#: protocols whose users authenticate with username+password (sing-box
#: ``users: [{username, password}]``) — the account_id is the username
_USERPASS_PROTOCOLS = frozenset({"naive", "socks", "http", "mixed"})
#: Values older 1.0.3 dashboards submitted for HIDDEN camouflage fields under
#: header_type=none — "never set", not a contradiction (GET was the schema
#: default before the verb became opt-in).  Keep this driver-owned: native
#: node agents vendor ``app.cores`` only and must never import the panel-only
#: Studio wizard package while rendering a core configuration.
_LEGACY_TCP_HTTP_DEFAULTS = {"http_method": "GET", "request_headers": None}
#: the derived (no studio document) render only knows how to bind THESE —
#: the remaining per-user protocols (naive/socks/http/mixed) exist only as
#: wizard-created listeners. anytls joins the derived set with hysteria2/
#: tuic: it is a password-only TLS protocol whose listener the driver can
#: mint end-to-end (self-signed pair included) with no wizard-only fields.
_DERIVED_PROTOCOLS = frozenset({"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "shadowtls", "snell"})


def _x25519_keypair() -> tuple[str, str]:
    """(private, public) raw-base64url keys in the exact sing-box reality /
    Xray `x25519` output format. Backed by the project's own crypto module
    (fast C backend when available, audited pure-Python otherwise — never a
    hard dependency on the local wheel situation)."""
    from app.crypto import x25519

    private_key, public_key = x25519.generate_keypair()

    def enc(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return enc(private_key), enc(public_key)


#: ShadowTLS v3 inner layer: fixed Shadowsocks chacha20-ietf-poly1305
#: (fast inner, no TLS cert of its own — the outer layer IS the TLS
#: face; a Trojan inner would add a second TLS handshake for zero
#: quality gain). SS-2022 was the first choice but multi-user SS-2022
#: behind ShadowTLS on the pinned sing-box 1.12.4 cuts every connection
#: at ~580 KB (reproduced standalone, server+client 1.12.4 and 1.14
#: client). Revisited on vendored 1.14.8 (Snell item): SS-2022 inner
#: passes 2 MB clean there, but switching would change every delivered
#: ShadowTLS link AND re-break on a 1.12.4 rollback — not clean, so the
#: classic inner stays.
_SHADOWTLS_INNER_METHOD = "chacha20-ietf-poly1305"
#: curated handshake hosts: stable, TLS1.3-capable, large-site faces.
#: The wizard offers these as the one quality knob (+ custom in advanced).
SHADOWTLS_HANDSHAKE_HOSTS = [
    "www.microsoft.com", "www.apple.com", "www.icloud.com",
    "www.amazon.com", "www.bing.com", "www.yahoo.com",
]


def _shadowtls_inner_password(outer_password: str) -> str:
    """Inner Shadowsocks user password (16-byte base64), derived
    from the account's outer ShadowTLS password — one stored secret per
    account, both layers always agree, nothing extra to persist/migrate."""
    digest = hashlib.sha256(
        f"zagros-shadowtls-inner:{outer_password}".encode("utf-8")).digest()
    return base64.b64encode(digest[:16]).decode()


def _shadowtls_outer_name(account_id: str) -> str:
    """Outer-layer user name. Deliberately NOT the account_id: the inner
    Shadowsocks user carries the account_id, so v2ray stats (users =
    account_ids) fold each byte exactly once. The outer name is also
    excluded from stats.inbounds at render time (second guard)."""
    return f"zg-st:{account_id}"


#: Snell v5 needs sing-box >= 1.14 (the vendored panel-pinned build).
SNELL_MIN_VERSION = (1, 14, 0)
#: obfs modes the v5 server struct accepts (verified against the binary;
#: Surge v4/v5 clients speak http — tls obfs is v1-v3 legacy there).
SNELL_OBFS_MODES = ("none", "http")


def _snell_bootstrap_userkey(psk: str) -> str:
    """Bootstrap userkey for a Snell listener with no panel user yet.

    A Snell inbound with NO users is a single-key server: anyone holding
    the server PSK (which every delivered link carries) could connect
    unaccounted. Keeping one bootstrap user whose userkey is derived
    from the PSK — and never delivered — holds the listener in
    multi-user mode until panel users replace it."""
    digest = hashlib.sha256(
        f"zagros-snell-bootstrap:{psk}".encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest[:24]).decode().rstrip("=")


class SingBoxDriver(BaseCoreDriver):
    """Driver for SagerNet sing-box (config-render + restart strategy)."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="sing-box",
        name="sing-box",
        description=(
            "Universal proxy platform by SagerNet. Config-render driver; "
            "natively serves vless/vmess/trojan/shadowsocks plus the "
            "consolidated Hysteria2 and TUIC v5 protocols, ShadowTLS v3 "
            "(real-TLS-handshake camouflage over an inner Shadowsocks layer), "
            "Snell v5 (Surge protocol, per-user userkey, sing-box 1.14+), (: the "
            "standalone hy2/tuic cores folded in — one verified matrix, "
            "unified per-user accounting), per-user AnyTLS / NaïveProxy / "
            "SOCKS5 / HTTP / mixed listeners, and still the richest native "
            "outbound set (wireguard, hysteria2, tuic, shadowsocks, socks, "
            "http) — the panel's prime chain target."
        ),
        protocols=sorted(_PROTOCOLS),
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.ONLINE_TRACKING,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.ROUTING,
            Capability.GEO_ROUTING,
            Capability.PROCESS_ROUTING,
            Capability.OUTBOUND_MANAGEMENT,
            Capability.CHAIN_ROUTING,
            Capability.UDP_SUPPORT,
        },
        config_schema={
            "type": "object",
            "properties": {
                "executable_path": {"type": "string"},
                "work_dir": {"type": "string"},
                "listen": {"type": "string", "default": "::"},
                "ports": {"type": "object"},
                "advertise_host": {"type": "string",
                                   "description": "public address the client app connects to; blank uses the subscription request host"},
                "allow_loopback_advertise": {"type": "boolean", "default": False,
                                             "description": "explicitly allow localhost in client links (development only)"},
                "ss_method": {"type": "string", "default": "aes-128-gcm"},
                "final_outbound": {"type": "string", "default": "direct"},
                "stats_enabled": {"type": "boolean", "default": True},
                "stats_api": {"type": "string", "default": "127.0.0.1:19091"},
                "clash_api": {"type": "string", "default": "127.0.0.1:19092",
                              "description": "loopback session API used for source-IP enforcement"},
                "geoip_db": {"type": "string"},
                "geosite_db": {"type": "string"},
            },
        },
        default_settings={
            "executable_path": "sing-box",
            "work_dir": "/var/lib/zagros/cores/sing-box",
            "listen": "::",
            "ports": {"vless": 10001, "vmess": 10002, "trojan": 10003, "shadowsocks": 10004,
                      "hysteria2": 4430, "tuic": 5443, "anytls": 8447,
                      "shadowtls": 8448, "snell": 8449},
            "advertise_host": "",
            "allow_loopback_advertise": False,
            "ss_method": "aes-128-gcm",
            "shadowtls_handshake_host": "www.microsoft.com",
            "snell_psk": "",
            "snell_obfs_mode": "none",
            "final_outbound": "direct",
            "geoip_db": "",
            "geosite_db": "",
            "stats_enabled": True,
            "stats_api": "127.0.0.1:19091",
            "clash_api": "127.0.0.1:19092",
            "log_buffer": 5000,
        },
        homepage="https://github.com/SagerNet/sing-box",
        release_repo="SagerNet/sing-box",
        studio_inbounds_path="/inbounds",
    )

    def __init__(self, settings: dict[str, Any] | None = None, *, backend: Any | None = None,
                 stats: Any | None = None):
        super().__init__(settings)
        if backend is None:
            from app.cores.drivers.singbox.backend import LocalSingBoxBackend

            backend = LocalSingBoxBackend(self.settings)
        self._backend = backend
        if stats is None:
            from app.cores.drivers.singbox.backend import V2RayStatsSource

            stats = V2RayStatsSource(self.settings["stats_api"])
        self._stats = stats
        self._accounts: dict[str, UserAccount] = {}
        self._native_rules: list[dict[str, Any]] = []
        self._native_outbounds: list[dict[str, Any]] = []
        self._chain_listeners: dict[tuple[str, int], ChainEndpoint] = {}
        self._usage = DeltaTracker()
        self._online_seen: dict[str, tuple[int, int]] = {}
        # Info logs correlate source and authenticated user by sing-box's
        # connection context ID; Clash API then tells us which sources remain
        # active and gives closeable connection IDs.
        self._log_sources: dict[str, str] = {}
        self._bound_log_events: set[str] = set()
        self._source_bindings: dict[tuple[str, str], tuple[Any, Any]] = {}
        self._v2ray_supported: bool | None = None  # lazy binary probe cache
        self._stats_degrade_warned = False
        self._studio_doc: dict[str, Any] | None = None  # set by apply_studio_document
        self._studio_link_meta: dict[str, dict[str, Any]] = {}  # per-tag link metadata
        self._stats_error: str | None = None
        # consolidation: persisted settings rows carry a
        # `ports` map WITHOUT the hysteria2/tuic/anytls keys — deep-merge the seed
        # defaults so the derived (pre-studio) render path never KeyErrors.
        port_defaults = dict(self.metadata.default_settings.get("ports") or {})
        self.settings["ports"] = {**port_defaults, **(self.settings.get("ports") or {})}
        self._self_signed_tags: set[str] = set()  # tags whose cert the panel minted

    # ------------------------------------------------------------------ #
    # config rendering + publishing
    # ------------------------------------------------------------------ #
    @staticmethod
    def _user_entry(account: UserAccount) -> dict[str, Any]:
        protocol = account.protocol
        # §3 L4: sing-box stats names are user>>><identity>>>>traffic>>>
        # <dir>; an identity containing ">>>" can never be parsed back
        # (the backend requires exactly 4 parts and silently drops the
        # row) — refuse to render such an identity at all.
        if ">>>" in account.account_id:
            raise CoreError(
                f"sing-box user identity {account.account_id!r} contains "
                "'>>>' and would be invisible to usage accounting")
        if protocol in _USERPASS_PROTOCOLS:
            _uname = str(account.settings.get("username") or "")
            if ">>>" in _uname:
                raise CoreError(
                    "sing-box username contains '>>>' and would be "
                    "invisible to usage accounting")
        entry: dict[str, Any] = {"name": account.account_id}
        if protocol == "shadowtls":
            entry = {"name": _shadowtls_outer_name(account.account_id),
                     "password": str(account.settings["password"])}
        elif protocol in ("hysteria2", "anytls"):
            # sing-box hysteria2/anytls users are {name, password}
            entry["password"] = str(account.settings["password"])
        elif protocol == "snell":
            # sing-box snell users are {name, userkey}; the name IS the
            # account_id, so v2ray stats fold each byte exactly once.
            entry["userkey"] = str(account.settings["password"])
        elif protocol in _USERPASS_PROTOCOLS:
            # naive/socks/http/mixed users are {username, password}; the
            # username IS the account identity (the stats service keys its
            # user>>> counters by it, exactly like `name` elsewhere)
            entry = {
                "username": str(account.settings.get("username") or account.account_id),
                "password": str(account.settings["password"]),
            }
        elif protocol in ("vless", "vmess"):
            entry["uuid"] = str(account.settings["id"])
            if protocol == "vless" and account.settings.get("flow"):
                entry["flow"] = account.settings["flow"]
        elif protocol == "tuic":
            # TUIC requires uuid+password. Current sing-box also accepts the
            # optional `name`, and the v2ray stats service needs that identity
            # to emit user>>>... counters. Omitting it made TUIC traffic
            # invisible while Hysteria2 accounted correctly.
            entry = {
                "name": account.account_id,
                "uuid": str(account.settings.get("uuid") or account.settings.get("id")),
                "password": str(account.settings["password"]),
            }
        else:
            entry["password"] = account.settings["password"]
        return entry

    def _render_inbounds(self) -> list[dict[str, Any]]:
        if self._studio_doc and self._studio_doc.get("inbounds"):
            return self._merge_studio_inbounds()
        ports: dict[str, int] = self.settings["ports"]
        inbounds: list[dict[str, Any]] = []
        for protocol in sorted(_DERIVED_PROTOCOLS):
            users = [
                self._user_entry(a)
                for a in self._accounts.values()
                if a.protocol == protocol and a.enabled
            ]
            if not users:
                # sing-box >=1.11 rejects inbounds whose users list is empty
                # ("initialize inbound[0]: missing password"). Render an
                # inbound only once it has at least one enabled user — a port
                # with nobody on it is dead weight anyway, and a fresh core
                # with no accounts starts cleanly with zero inbounds.
                continue
            ss_extra: dict[str, Any] = {}
            if protocol == "shadowsocks":
                ss_extra["method"] = self._ss_checked_method(str(self.settings["ss_method"]))
                psk = self._ss_server_psk()  # mandatory iPSK for 2022 ciphers
                if psk:
                    ss_extra["password"] = psk
            tls_extra: dict[str, Any] = {}
            if protocol in ("hysteria2", "tuic", "anytls"):
                # TLS is MANDATORY for these protocols in sing-box (unlike
                # the classic four) — a derived listener mints the panel
                # self-signed pair exactly like the studio path does.
                tag = f"{protocol}-in"
                cert_path, key_path = self._studio_materialize_certificate(tag, None, None)
                self._self_signed_tags.add(tag)
                tls_extra["tls"] = {"enabled": True, "server_name": "",
                                    "certificate_path": cert_path, "key_path": key_path}
                if protocol == "tuic":
                    tls_extra["congestion_control"] = "bbr"
                    tls_extra["zero_rtt_handshake"] = True
            if protocol == "shadowtls":
                inbounds.extend(self._shadowtls_pair(
                    tag="shadowtls-in",
                    listen=str(self.settings["listen"]),
                    port=int(ports[protocol]),
                    handshake_host=str(
                        self.settings.get("shadowtls_handshake_host")
                        or "www.microsoft.com"),
                    handshake_port=443, strict_mode=True,
                    accounts=[a for a in self._accounts.values()
                              if a.protocol == "shadowtls" and a.enabled],
                ))
                continue
            if protocol == "snell":
                inbounds.append({
                    "type": "snell", "tag": "snell-in",
                    "listen": self.settings["listen"],
                    "listen_port": int(ports[protocol]),
                    "version": 5,
                    "psk": self._snell_server_psk(),
                    "users": users,
                    **({"obfs_mode": str(self.settings.get("snell_obfs_mode"))}
                       if str(self.settings.get("snell_obfs_mode") or "none") != "none"
                       else {}),
                })
                continue
            inbounds.append({
                "type": protocol,
                "tag": f"{protocol}-in",
                "listen": self.settings["listen"],
                "listen_port": int(ports[protocol]),
                "users": users,
                **ss_extra,
                **tls_extra,
            })
        for (protocol, port), _ep in sorted(self._chain_listeners.items()):
            inbounds.append({
                "type": protocol,
                "tag": f"zg-chain-{protocol}-{port}",
                "listen": "127.0.0.1",
                "listen_port": port,
            })
        return inbounds

    # ------------------------------------------------------------------ #
    # Config Studio bridge — the applied document becomes the LISTENER truth,
    # users stay platform-driven (attached per protocol at render time)
    # ------------------------------------------------------------------ #


    def export_config_document(self) -> dict[str, Any]:
        """Studio seed: the current effective document (pure render — works
        equally when the core is stopped; this fixed the 422 wizard saw on a
        non-running sing-box)."""
        return self.render_config()

    def _native_config_path(self) -> str:
        """The rendered sing-box.json the binary runs (backend-owned)."""
        path = getattr(self._backend, "config_path", None) \
            or self.settings.get("config_path")
        if path:
            return str(path)
        return os.path.join(str(self.settings.get("work_dir") or "."),
                            "sing-box.json")

    def _reality_harvest(self) -> dict[str, tuple[Any, Any]]:
        """tag → (private_key, short_id) from the rendered config last
        applied — migration source for pre-fix wizard documents.  NOTE:
        pre-fix renders re-minted on every render, so the harvested
        identity is the LAST APPLIED listener's; customers refresh
        their subscription once and are stable from then on."""
        import json

        try:
            with open(self._native_config_path(), encoding="utf-8") as fh:
                native = json.load(fh)
        except (OSError, ValueError):
            return {}
        out: dict[str, tuple[Any, Any]] = {}
        for ib in (native or {}).get("inbounds") or []:
            if not isinstance(ib, dict):
                continue
            reality = ((ib.get("tls") or {}).get("reality") or {})
            if reality.get("private_key"):
                out[str(ib.get("tag") or "")] = (
                    reality.get("private_key"), reality.get("short_id"))
        return out

    def normalize_studio_document(self, document: dict[str, Any]) -> dict[str, Any]:
        """Persist REALITY identity into wizard entries (mint once,
        harvest the live listener's keys on migration) so render_config
        and delivery are pure functions of the document."""
        from app.cores.reality import normalize_reality_document

        return normalize_reality_document(
            document,
            is_wizard_entry=lambda e: not (e.get("type")
                                           and e.get("listen_port")),
            harvest=self._reality_harvest(),
            public_key_implies_reality=True,
        )

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        """Preview gate: REALITY identity errors (pasted public_key
        without/mismatching its private half, malformed shortIds)
        surface in the dry-run, not only at apply."""
        try:
            self.normalize_studio_document(document or {})
        except CoreError as exc:
            return [str(exc)]
        return []

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        """Adopt the studio document: inbounds materialize on the binary
        (translation is STRICT — an unmappable key fails loudly instead of
        being silently dropped); restart only when running."""
        self._studio_doc = self.normalize_studio_document(
            copy.deepcopy(document))
        rendered = self.render_config()
        await asyncio.to_thread(self._backend.apply_config, rendered)
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.restart)
            await self._wait_listeners(rendered)

    async def _wait_listeners(self, rendered: dict[str, Any]) -> None:
        """Gate RUNNING on public listeners and configured control planes.

        A TCP bind proves the configured address exists; a real StatsService
        query additionally proves that the probe-positive binary registered
        the API dialect the accounting recorder will use.  Any failure stops
        the partially started process, so status cannot settle on RUNNING with
        a yellow connection-refused warning a few seconds later.
        """
        try:
            verify = getattr(self._backend, "wait_listeners", None)
            verified_runtime = callable(verify)
            if verified_runtime:
                await asyncio.to_thread(verify, rendered)
            experimental = rendered.get("experimental") or {}
            # Test/extension backends predating the readiness contract have no
            # way to prove a process was started; retain their legacy behavior.
            # The production backend always implements wait_listeners.
            if verified_runtime and experimental.get("v2ray_api"):
                try:
                    await asyncio.to_thread(self._stats.query_user_counters)
                except Exception as exc:
                    address = self.settings.get("stats_api", "127.0.0.1:19091")
                    self._stats_error = (
                        f"sing-box stats listener failed readiness on {address}: {exc}"
                    )
                    raise CoreError(self._stats_error) from exc
        except Exception:
            # A failed readiness gate must not leave a partially-bound process
            # pretending to be healthy.
            await asyncio.to_thread(self._backend.stop)
            raise

    def _shadowtls_pair(
        self, *, tag: str, listen: str, port: int, handshake_host: str,
        handshake_port: int, strict_mode: bool,
        accounts: list[UserAccount],
        bootstrap: tuple[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Two-layer ShadowTLS v3 listener: outer shadowtls inbound
        (per-user password, detour) + inner Shadowsocks inbound with NO
        listen socket (reachable only through the detour, never dialed
        directly).

        Accounting exactly once: inner users are named by account_id
        (the stats identity, also the routing auth_user); outer users
        carry a zg-st: name that is never in stats.users."""
        inner_tag = f"zg-st-inner-{tag}"
        if accounts:
            outer_users = [self._user_entry(a) for a in accounts]
            inner_users = [
                {"name": a.account_id,
                 "password": _shadowtls_inner_password(
                     str(a.settings["password"]))}
                for a in accounts
            ]
        elif bootstrap is not None:
            boot_name, boot_password = bootstrap
            outer_users = [{"name": boot_name, "password": boot_password}]
            inner_users = [{
                "name": f"zg-st-boot:{tag}",
                "password": _shadowtls_inner_password(boot_password),
            }]
        else:
            outer_users, inner_users = [], []
        outer = {
            "type": "shadowtls", "tag": tag, "listen": listen,
            "listen_port": int(port), "version": 3,
            "users": outer_users,
            "handshake": {"server": handshake_host,
                          "server_port": int(handshake_port)},
            "strict_mode": bool(strict_mode),
            "detour": inner_tag,
        }
        inner = {
            "type": "shadowsocks", "tag": inner_tag,
            "method": _SHADOWTLS_INNER_METHOD,
            # users only, no top-level password: no shared inner secret
            # exists that could authenticate anyone by itself.
            "users": inner_users,
        }
        return [outer, inner]

    def _merge_studio_inbounds(self) -> list[dict[str, Any]]:
        merged: list[dict[str, Any]] = []
        self._studio_link_meta = {}
        for raw in self._studio_doc["inbounds"]:
            ib = self._studio_entry_to_native(raw)
            tag = str(ib.get("tag") or "")
            if tag.startswith("zg-chain-"):
                continue  # chain listeners are managed, never doc-owned
            # sing-box strictly rejects unknown fields — panel-side link
            # metadata (reality public key, client flow hint, …) must NOT
            # leak into the rendered document; keep it in the side map the
            # delivery path reads instead (probe vs real binary)
            if tag in self._self_signed_tags:
                ib["_self_signed_cert"] = True  # delivery emits insecure=1 honestly
            meta = {k: ib.pop(k) for k in list(ib) if k.startswith("_")}
            if meta:
                self._studio_link_meta[tag] = meta
            ptype = ib.get("type")
            if ptype == "shadowtls":
                accounts = [
                    a for a in self._accounts.values()
                    if a.protocol == "shadowtls" and a.enabled
                    and self._account_selects(a, tag)
                ]
                bootstrap = None
                if not accounts and ib.get("users"):
                    first = ib["users"][0]
                    bootstrap = (str(first.get("name") or tag),
                                 str(first.get("password") or ""))
                handshake = ib.get("handshake") or {}
                merged.extend(self._shadowtls_pair(
                    tag=tag,
                    listen=str(ib.get("listen") or self.settings["listen"]),
                    port=int(ib.get("listen_port") or 0),
                    handshake_host=str(handshake.get("server") or ""),
                    handshake_port=int(handshake.get("server_port") or 443),
                    strict_mode=bool(ib.get("strict_mode", True)),
                    accounts=accounts, bootstrap=bootstrap,
                ))
            elif ptype in _PROTOCOLS:
                users = [
                    self._user_entry(a)
                    for a in self._accounts.values()
                    if a.protocol == ptype and a.enabled
                    and self._account_selects(a, tag)
                ]
                # the wizard-level credential (anytls listener password,
                # optional socks/http/naive user) stays as a bootstrap
                # identity ONLY while no panel user is on the listener —
                # once real accounts exist they are the user list, so a
                # revoked user cannot keep connecting through it
                bootstrap = list(ib.get("users") or [])
                if users:
                    ib["users"] = users
                    merged.append(ib)
                elif ptype in ("hysteria2", "tuic"):
                    # These native QUIC inbounds accept an empty users list
                    # (verified against real sing-box 1.12.4/current). Keep an
                    # explicitly created listener bound immediately; it simply
                    # authenticates nobody until the first grant arrives.
                    ib["users"] = []
                    merged.append(ib)
                elif ptype == "snell":
                    # bootstrap user holds multi-user mode while nobody
                    # is assigned (psk-only would be an open single-key
                    # server); panel users replace it wholesale.
                    ib["users"] = bootstrap
                    merged.append(ib)
                elif ptype == "anytls":
                    # anytls REQUIRES a non-empty users list — the wizard's
                    # listener password keeps the listener bound
                    ib["users"] = bootstrap
                    merged.append(ib)
                elif ptype in _USERPASS_PROTOCOLS:
                    # socks/http/mixed accept no users (= open proxy) — keep
                    # the operator's wizard user if any; naive needs users
                    if bootstrap or ptype != "naive":
                        if bootstrap:
                            ib["users"] = bootstrap
                        else:
                            ib.pop("users", None)
                        merged.append(ib)
                # Other account protocols retain the conservative no-user
                # drop because older sing-box versions reject some empty
                # listener shapes.
            else:
                merged.append(ib)
        for (protocol, port), _ep in sorted(self._chain_listeners.items()):
            merged.append({
                "type": protocol,
                "tag": f"zg-chain-{protocol}-{port}",
                "listen": "127.0.0.1",
                "listen_port": port,
            })
        return merged

    @staticmethod
    def _account_selects(account: UserAccount, tag: str) -> bool:
        """Grant selection honored at RENDER time too: an account granted
        inbound A must not be written into inbound B of the same protocol
        (delivery already filtered this way; the listener did not)."""
        selected = account.settings.get("inbound_tags")
        if selected and tag not in {str(t) for t in selected}:
            return False
        excluded = account.settings.get("excluded_inbounds") or []
        return tag not in {str(t) for t in excluded}

    #: protocols the wizard can materialize — verified live against
    #: sing-box 1.12.4 (`sing-box check` per offered combo)
    _STUDIO_PROTOCOLS = {
        "vless", "vmess", "trojan", "shadowsocks",
        "socks", "http", "mixed", "naive", "anytls", "hysteria2", "tuic",
        "shadowtls", "snell",
    }

    #: Shadowsocks 2022 ciphers - their passwords ARE the AEAD keys and must
    #: be base64 PSKs of an exact byte size (verified live: a 2022 cipher
    #: with a legacy string password fails `sing-box check` "missing psk").
    #: The default ss_method stays aes-128-gcm (password = free-form string).
    _SS2022_PSK_BYTES: ClassVar[dict[str, int]] = {
        "2022-blake3-aes-128-gcm": 16,
        "2022-blake3-aes-256-gcm": 32,
    }
    #: methods the binary actually serves (verified per method against 1.12.4;
    #: 2022-blake3-chacha20-poly1305 is Xray-only and rejected here).
    _SS_SUPPORTED_METHODS: ClassVar[frozenset[str]] = frozenset({
        "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
        "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    })

    def _ss_checked_method(self, method: str) -> str:
        if method not in self._SS_SUPPORTED_METHODS:
            raise CoreError(
                f"sing-box does not implement shadowsocks method '{method}' "
                f"(verified against the real binary) — supported: "
                f"{sorted(self._SS_SUPPORTED_METHODS)}."
            )
        return method

    def _ss_server_psk(self, method: str | None = None) -> str | None:
        """Server-level identity PSK (iPSK) for Shadowsocks-2022 methods.

        sing-box rejects a 2022 inbound without it ("missing psk") and every
        client needs it (ss:// encodes ``method:iPSK:uPSK``). Generated once,
        persisted 0600 under work_dir per key-size, exactly like the
        tuic/hysteria2 bootstrap-secret convention. None for classic methods
        (the free-form per-user password suffices there).
        """
        method = str(method or self.settings.get("ss_method") or "aes-128-gcm")
        size = self._SS2022_PSK_BYTES.get(method)
        if not size:
            return None
        work_dir = str(self.settings.get("work_dir") or ".")
        path = os.path.join(work_dir, f".ss-2022-psk-{size}")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                stored = fh.read().strip()
            if stored:
                return stored
        os.makedirs(work_dir, exist_ok=True)
        psk = base64.b64encode(secrets.token_bytes(size)).decode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(psk + "\n")
        return psk

    def _snell_server_psk(self) -> str:
        """Server PSK for the derived Snell listener: operator setting
        wins; otherwise generated once and persisted 0600 under
        work_dir (ss-2022 iPSK convention), so delivered links stay
        valid across restarts."""
        configured = str(self.settings.get("snell_psk") or "").strip()
        if configured:
            return configured
        work_dir = str(self.settings.get("work_dir") or ".")
        path = os.path.join(work_dir, ".snell-psk")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                stored = fh.read().strip()
            if stored:
                return stored
        os.makedirs(work_dir, exist_ok=True)
        psk = secrets.token_urlsafe(24)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(psk + "\n")
        return psk

    def _normalize_account(self, account: UserAccount) -> UserAccount:
        """Derive engine-mandated credential material ONCE at the ingest
        boundary (create/update/sync), so render paths never re-mint and
        every consumer — listener, share link, delivery — sees the same
        values. UserAccount is frozen; normalization returns a NEW object.

        * ss with a 2022 method: ``password`` becomes a proper base64 PSK
          (deterministically expanded from the stored secret when it is not
          one already — the stored row/subscription keeps the ORIGINAL
          secret, so this must be a pure function of it);
        * uuid-carrying protocols (tuic): accept legacy ``id`` as ``uuid``.
        """
        if account.protocol == "shadowsocks":
            method = str(self.settings.get("ss_method") or "aes-128-gcm")
            need = self._SS2022_PSK_BYTES.get(method)
            secret = str(account.settings.get("password") or "")
            if need and secret:
                try:
                    raw = base64.b64decode(secret, validate=True)
                except Exception:
                    raw = b""
                if len(raw) != need:
                    digest = hashlib.sha256(secret.encode("utf-8")).digest()
                    account = account.model_copy(update={
                        "settings": {
                            **account.settings,
                            "password": base64.b64encode(digest[:need]).decode(),
                        }
                    })
        elif account.protocol == "tuic" and not account.settings.get("uuid"):
            legacy_id = account.settings.get("id")
            if legacy_id is not None:
                account = account.model_copy(update={
                    "settings": {**account.settings, "uuid": str(legacy_id)}
                })
        return account

    @staticmethod
    def _studio_tcp_camouflage(tag: str, raw: dict[str, Any], *, proto: str,
                               net: str, security: str) -> dict[str, Any] | None:
        """TCP (raw) HTTP camouflage — the same wizard xray offers for its
        RAW header (v1.0.3). sing-box has no ``tcpSettings.header``; its
        equivalent is the V2Ray ``http`` transport (plain HTTP/1.1 without
        TLS, HTTP/2 under TLS), which VERIFIES host/path/method and writes
        the extra headers into the response. Returns the transport struct
        for ``header_type=http``, ``None`` for plain TCP; contradictions
        (http facts without the header, unknown header kinds, REALITY) are
        refused loudly instead of being dropped."""
        from app.studio.headers import parse_http_headers

        header_type = str(raw.get("header_type") or "none").lower()
        if net not in ("", "tcp"):
            if header_type not in ("", "none"):
                raise CoreError(
                    f"inbound '{tag}': header_type applies to the TCP (raw) "
                    f"transport only — the {net} transport already IS an "
                    "HTTP-shaped carrier.")
            return None
        if header_type in ("", "none"):
            # a value equal to its schema default is "never set" (older
            # dashboards submitted GET even under header_type=none); only an
            # EXPLICIT http fact contradicts a plain TCP listener
            def _explicit(key: str) -> bool:
                value = raw.get(key)
                if value in (None, "", [], {}):
                    return False
                default = _LEGACY_TCP_HTTP_DEFAULTS.get(key)
                if default in (None, ""):
                    return True
                return str(value).strip().lower() != str(default).strip().lower()

            leftover = [k for k in ("http_method", "request_headers") if _explicit(k)]
            if leftover:
                raise CoreError(
                    f"TCP inbound '{tag}': {leftover} require header_type=http "
                    "(plain TCP carries no HTTP layer).")
            return None
        if header_type != "http":
            raise CoreError(
                f"TCP inbound '{tag}': header_type '{header_type}' is not a "
                "sing-box TCP header — supported: none, http.")
        if proto not in ("vless", "vmess", "trojan"):
            raise CoreError(
                f"TCP inbound '{tag}': HTTP camouflage exists for VLESS/VMess/"
                f"Trojan listeners only, not {proto}.")
        if security == "reality":
            raise CoreError(
                f"TCP inbound '{tag}': REALITY already camouflages the stream — "
                "an HTTP layer on top is not a client-supported combination; "
                "pick header none.")
        # the verb is VERIFIED by sing-box once set (every other method gets
        # HTTP 404) and share links have no parameter for it, while sing-box
        # and xray clients send PUT by default — so it is only ever emitted
        # on an explicit request (live rc4: the old GET default locked every
        # subscription client out: "v2ray-http: unexpected status: 404").
        method = str(raw.get("http_method") or "").strip().upper()
        if method and not method.isalpha():
            raise CoreError(f"TCP inbound '{tag}': http method '{method}' is invalid.")
        path_raw = raw.get("path") or "/"
        paths = ([p.strip() for p in str(path_raw).split(",") if p.strip()]
                 if isinstance(path_raw, str) else [str(p) for p in path_raw])
        if len(paths) != 1:
            raise CoreError(
                f"TCP inbound '{tag}': sing-box verifies ONE camouflage path "
                f"(xray-style comma lists are not accepted), got {path_raw!r}.")
        path = paths[0]
        if not path.startswith("/"):
            raise CoreError(
                f"TCP inbound '{tag}': the camouflage path must start with '/', "
                f"got {path!r}.")
        headers = parse_http_headers(raw.get("request_headers"),
                                     context=f"TCP/http inbound '{tag}' request")
        pasted_host = None
        for name in list(headers):
            if name.lower() == "host":
                # Host is sing-box's dedicated `host` verifier, never an
                # extra header (extra headers are echoed in the RESPONSE)
                pasted_host = headers.pop(name)
        host_raw = raw.get("host") or pasted_host
        hosts = ([h.strip() for h in str(host_raw).split(",") if h.strip()]
                 if isinstance(host_raw, str) else list(host_raw or []))
        transport: dict[str, Any] = {"type": "http", "path": path}
        if method:
            transport["method"] = method
        if hosts:
            transport["host"] = hosts
        if headers:
            transport["headers"] = headers
        return transport

    def _studio_entry_to_native(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Studio entry {tag, protocol, listen, port, …wizard fields} → native
        sing-box inbound. Every wizard field maps somewhere; anything
        unmappable raises CoreError (never silently ignored)."""
        if raw.get("type") and raw.get("listen_port"):
            return dict(raw)  # already native (edited in Advanced Mode)

        proto = str(raw.get("protocol") or raw.get("type") or "")
        if proto not in self._STUDIO_PROTOCOLS:
            raise CoreError(
                f"studio inbound '{raw.get('tag')}': sing-box has no server "
                f"inbound '{proto}' — WireGuard exists in sing-box only as an "
                "OUTBOUND (a WireGuard *listener* is the WireGuard core's job); "
                "redirect/tproxy/tun are transparent-proxy facilities, "
                "not per-user inbounds."
            )
        known = {"tag", "protocol", "listen", "port", "inbound_variant",
                 "transport", "security",
                 "path", "host", "headers", "service_name", "authority",
                 "sni", "alpn", "method", "flow", "fingerprint", "public_key",
                 "reality_private_key", "reality_short_ids",
                 "congestion_control", "zero_rtt", "up_mbps", "down_mbps", "obfs",
                 "cipher", "ports", "ipsec_psk", "certificate", "certificate_key",
                 "mode", "username", "password", "auth", "padding_scheme",
                 "masquerade",
                 # http transport verb + arbitrary header
                 # maps (ws/http); item 6 — certificate-by-path mode.
                 "http_method", "certificate_path", "certificate_key_path",
                 # v1.0.3: TCP (raw) HTTP camouflage — the xray RAW/TCP
                 # wizard on sing-box (rendered as the V2Ray http transport)
                 "header_type", "request_headers",
                 # shadowtls quality knobs
                 "handshake_host", "handshake_custom_host",
                 "handshake_port", "strict_mode",
                 # snell quality knobs
                 "obfs_mode", "obfs_host"}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise CoreError(
                f"studio inbound '{raw.get('tag')}': fields not translatable "
                f"to a sing-box listener: {unknown} — edit raw JSON instead."
            )
        ib: dict[str, Any] = {
            "type": proto,
            "tag": raw["tag"],
            "listen": raw.get("listen") or self.settings["listen"],
            "listen_port": int(raw["port"]),
        }
        if proto == "shadowtls":
            # Quality knobs only: handshake host (curated list, custom
            # override in advanced), port (the inbound port), strict
            # mode. Inner layer is fixed Shadowsocks by design; version is
            # always 3 (v1/v2 are probe-able legacy).
            host = str(raw.get("handshake_custom_host")
                       or raw.get("handshake_host") or "").strip()
            if not host or "://" in host or "/" in host or " " in host:
                raise CoreError(
                    f"shadowtls inbound '{raw['tag']}': handshake host "
                    f"{host!r} is not a bare TLS site hostname "
                    "(e.g. www.microsoft.com).")
            password = str(raw.get("password") or "")
            if not password:
                raise CoreError(
                    "shadowtls needs a listener password (keeps the "
                    "listener bound while no panel user is assigned; "
                    "assigned users get their own outer passwords).")
            boot_name = str(raw.get("username") or raw["tag"])
            if ">>>" in boot_name:
                raise CoreError(
                    "sing-box listener user name contains '>>>' and "
                    "would be invisible to usage accounting")
            ib.update({
                "version": 3,
                "users": [{"name": boot_name, "password": password}],
                "handshake": {
                    "server": host,
                    "server_port": int(raw.get("handshake_port") or 443),
                },
                "strict_mode": bool(raw.get("strict_mode", True)),
                "detour": f"zg-st-inner-{raw['tag']}",
            })
            return ib
        if proto == "snell":
            # Quality knobs only: port (the inbound port), obfs mode;
            # version is always 5 (v4 clients speak the same wire; v6
            # shaping is a later item). The wizard password IS the
            # server PSK every link carries; panel users authenticate
            # with their own userkey on top of it.
            psk = str(raw.get("password") or "")
            if not psk:
                raise CoreError(
                    "snell needs a server PSK (the wizard password; "
                    "assigned users get their own userkeys).")
            obfs_mode = str(raw.get("obfs_mode") or "none").lower()
            if obfs_mode not in SNELL_OBFS_MODES:
                raise CoreError(
                    f"snell inbound '{raw['tag']}': obfs_mode "
                    f"{obfs_mode!r} is not servable — v5 supports "
                    f"{list(SNELL_OBFS_MODES)} (tls obfs is Snell "
                    "v1-v3 legacy; Surge v4/v5 speak http).")
            ib.update({
                "version": 5,
                "psk": psk,
                "users": [{"name": str(raw["tag"]),
                           "userkey": _snell_bootstrap_userkey(psk)}],
            })
            if obfs_mode != "none":
                ib["obfs_mode"] = obfs_mode
                if raw.get("obfs_host"):
                    ib["_obfs_host"] = str(raw["obfs_host"])
            return ib
        # transport — explicit selection wins (dynamic wizard sends it);
        # a transport sing-box cannot serve fails loudly instead of silently
        # degrading the listener to plain TCP
        net = str(raw.get("transport") or "").lower()
        security = str(raw.get("security") or "none").lower()
        certificate_keys = ("certificate", "certificate_key",
                            "certificate_path", "certificate_key_path")
        if security != "tls" and any(raw.get(key) for key in certificate_keys):
            raise CoreError(
                f"studio inbound '{raw.get('tag')}': certificate material is "
                f"invalid for security={security}; certificates belong only "
                "to TLS listeners."
            )
        if proto == "shadowsocks" and net not in ("", "tcp"):
            raise CoreError(
                "sing-box shadowsocks inbounds have no transport field at all "
                "(TCP+UDP in-protocol) — pick VLESS/VMess/Trojan for ws/gRPC/h2."
            )
        if net == "xhttp" and proto not in ("hysteria2", "tuic"):
            raise CoreError(
                f"sing-box cannot serve a {proto} inbound over xhttp "
                f"(xhttp is Xray-only) — pick ws/httpupgrade/grpc/http instead."
            )
        # naive (HTTPS/2) and anytls have NO transport field physically (sing-box
        # struct literally lacks it — "unknown field transport", verified); the
        # wizard's transport pick for them is decorative and is dropped here
        skip_transport = proto in ("naive", "anytls")
        camouflage = self._studio_tcp_camouflage(
            str(raw["tag"]), raw, proto=proto, net=net, security=security)
        if camouflage is not None:
            ib["transport"] = camouflage
        elif net == "grpc" and not skip_transport or raw.get("service_name"):
            if not raw.get("service_name"):
                raise CoreError("gRPC inbound requires service_name")
            ib["transport"] = {"type": "grpc", "service_name": raw["service_name"]}
        elif net == "httpupgrade" and not skip_transport:
            ib["transport"] = {"type": "httpupgrade", "path": raw.get("path") or "/",
                               **({"host": raw["host"]} if raw.get("host") else {})}
        elif net == "http" and not skip_transport:
            from app.studio.headers import parse_http_headers

            _h = raw.get("host")
            _headers = parse_http_headers(raw.get("headers"),
                                          context=f"http inbound '{raw['tag']}'")
            ib["transport"] = {"type": "http",
                               **({"path": raw["path"]} if raw.get("path") else {}),
                               **({"method": str(raw["http_method"])} if raw.get("http_method") else {}),
                               **({"host": [_h] if isinstance(_h, str) else _h} if _h else {}),
                               **({"headers": _headers} if _headers else {})}
        elif net == "quic" and proto not in ("hysteria2", "tuic") and not skip_transport:
            # sing-box DOES have a generic quic transport, but it refuses to
            # boot it without TLS ("create server transport: quic: TLS
            # required", verified) — so it is only offered under TLS/REALITY.
            if security not in ("tls", "reality"):
                raise CoreError(
                    "a QUIC transport requires TLS or REALITY in sing-box."
                )
            ib["transport"] = {"type": "quic"}
        elif skip_transport:
            pass  # decorative transport choice (see above)
        elif net == "ws" or raw.get("path") is not None or raw.get("host"):
            from app.studio.headers import parse_http_headers

            headers = parse_http_headers(raw.get("headers"),
                                         context=f"ws inbound '{raw['tag']}'")
            if raw.get("host"):
                headers["Host"] = str(raw["host"])
            ib["transport"] = {"type": "ws", "path": raw.get("path") or "/",
                               **({"headers": headers} if headers else {})}
        # security — explicit; reality is verified per-protocol below.
        # Hysteria2 and TUIC are QUIC application protocols whose wire ALPN is
        # h3. The generic TLS wizard historically persisted its HTTP/TCP
        # default (h2,http/1.1): sing-box accepted the JSON and bound UDP, but
        # real clients immediately closed during protocol negotiation. Repair
        # that legacy desired state at the renderer boundary so existing
        # Studio documents and newly-created listeners both become usable;
        # delivery mirrors this native TLS block and therefore also emits h3.
        alpn = ["h3"] if proto in ("hysteria2", "tuic") else raw.get("alpn")
        if proto in ("socks", "mixed"):
            if security not in ("", "none"):
                raise CoreError(
                    f"sing-box {proto} inbounds do not carry a TLS section "
                    "(verified against the binary) — terminate TLS upstream or "
                    "pick the http inbound."
                )
        elif proto == "shadowsocks":
            if security not in ("", "none"):
                raise CoreError(
                    "sing-box shadowsocks inbounds do not carry a TLS section — "
                    "Shadowsocks IS the encryption layer itself."
                )
        elif proto == "trojan" and security in ("", "none"):
            raise CoreError(
                "Trojan without TLS is not offered — the protocol's identity IS "
                "the TLS layer; pick TLS or REALITY."
            )
        elif proto in ("hysteria2", "tuic") and security not in ("", "tls"):
            raise CoreError(
                f"TLS is mandatory for {proto} in sing-box (QUIC handshake is "
                f"TLS1.3); '{security}' is not servable — use the TLS security "
                "(the only one the wizard offers for these protocols)."
            )
        # naive used to demand a wizard-level username/password pair; users
        # are panel accounts now (assigned through core access) — the
        # optional wizard pair is only a bootstrap identity.
        if security == "reality" or raw.get("public_key"):
            if proto in ("vmess", "shadowsocks"):
                raise CoreError(
                    f"REALITY is not offered for {proto} — clients only do the "
                    "REALITY handshake under VLESS/Trojan."
                )
            from app.cores.reality import resolve_reality

            private, public, short_ids = resolve_reality(
                raw, tag=str(raw.get("tag") or ""))
            sni = str(raw.get("sni") or "").split(":")[0]
            if not sni:
                raise CoreError("reality inbound needs a camouflage SNI")
            ib["tls"] = {
                "enabled": True,
                "server_name": sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": sni, "server_port": 443},
                    "private_key": private,
                    "short_id": short_ids,
                },
                **({"alpn": alpn} if alpn else {}),
            }
            ib["_reality_public_key"] = public  # → side map (delivery), never rendered
        elif security == "tls" or proto in ("naive", "anytls", "hysteria2", "tuic"):
            if raw.get("certificate_path") or raw.get("certificate_key_path"):
                # Mode B(path): reference the operator's PEM
                # files in place — validated like any pasted pair first.
                from app.studio.certs import CertificateError, validate_pem_pair_paths

                try:
                    validate_pem_pair_paths(
                        str(raw.get("certificate_path") or ""),
                        str(raw.get("certificate_key_path") or ""),
                        context=f"TLS inbound '{raw['tag']}'")
                except CertificateError as exc:
                    raise CoreError(str(exc)) from exc
                cert_path, key_path = str(raw["certificate_path"]), str(raw["certificate_key_path"])
            else:
                cert_path, key_path = self._studio_materialize_certificate(
                    str(raw["tag"]), raw.get("certificate"), raw.get("certificate_key"),
                )
            ib["tls"] = {
                "enabled": True,
                "server_name": raw.get("sni") or "",
                "certificate_path": cert_path,
                "key_path": key_path,
                **({"alpn": alpn} if alpn else {}),
            }
        # protocol specifics
        if proto == "shadowsocks":
            if raw.get("method"):
                ib["method"] = self._ss_checked_method(str(raw["method"]))
            psk = self._ss_server_psk(str(raw.get("method") or "") or None)
            if psk:
                ib["password"] = psk  # mandatory iPSK for 2022 ciphers
        if proto == "vless" and raw.get("flow"):
            ib["_client_flow"] = raw["flow"]  # client-level, link rendering
        if proto in ("socks", "http", "mixed", "naive"):
            if raw.get("username"):
                ib["users"] = [{
                    "username": str(raw["username"]),
                    "password": str(raw.get("password") or ""),
                }]
                if proto == "naive" and not raw.get("password"):
                    raise CoreError("naive users need a password.")
        if proto == "anytls":
            password = str(raw.get("password") or "")
            if not password:
                raise CoreError(
                    "anytls needs a listener password (sing-box refuses an "
                    "anytls inbound without at least one user; panel users "
                    "assigned to this inbound are added next to it)."
                )
            _anytls_name = str(raw.get("username") or raw["tag"])
            if ">>>" in _anytls_name:  # §3 L4: unparseable stats identity
                raise CoreError(
                    "sing-box listener user name contains '>>>' and "
                    "would be invisible to usage accounting")
            ib["users"] = [{"name": _anytls_name,
                            "password": password}]
            if raw.get("padding_scheme"):
                scheme = raw["padding_scheme"]
                ib["padding_scheme"] = (
                    scheme if isinstance(scheme, list)
                    else [s.strip() for s in str(scheme).splitlines() if s.strip()]
                )
        if proto == "hysteria2":
            for k in ("up_mbps", "down_mbps"):
                if raw.get(k) not in (None, ""):
                    ib[k] = int(raw[k])
            if raw.get("obfs"):
                ib["obfs"] = {"type": "salamander", "password": raw["obfs"]}
            if raw.get("masquerade"):
                ib["masquerade"] = str(raw["masquerade"])
        if proto == "tuic":
            # BBR + 0-RTT default: cubic/new_reno collapse on lossy
            # paths; operator choice still wins when set.
            ib["congestion_control"] = raw.get("congestion_control") or "bbr"
            if raw.get("zero_rtt") or raw.get("zero_rtt") is None:
                # verified against the real binary: sing-box tuic inbounds
                # accept zero_rtt_handshake (1.12.4 + vendored 1.13.16,
                # `sing-box check` green on both)
                ib["zero_rtt_handshake"] = True
        return ib

    def _studio_materialize_certificate(
        self, tag: str, cert_pem: Any, key_pem: Any,
    ) -> tuple[str, str]:
        """Wizard TLS: uploaded PEM contents are written panel-side (uploads
        must come as a pair); blank = generate a self-signed certificate —
        the wizard help tells the operator to upload a real pair for
        production SNI."""
        if bool(cert_pem) != bool(key_pem):
            raise CoreError(
                f"TLS inbound '{tag}': upload certificate AND private key together."
            )
        if cert_pem:
            # REAL validation (item 10): parse the pair and require a match
            # BEFORE writing anything — a malformed/mismatched pair fails the
            # preview/apply with a precise reason instead of a cryptic
            # sing-box start error. Expiry is reported, never hidden.
            from datetime import datetime, timezone

            from cryptography import x509
            from cryptography.hazmat.primitives import serialization

            try:
                cert = x509.load_pem_x509_certificate(str(cert_pem).encode())
            except ValueError as exc:
                raise CoreError(f"TLS inbound '{tag}': certificate is not a valid PEM ({exc}).") from exc
            try:
                key = serialization.load_pem_private_key(
                    str(key_pem).encode(), password=None)
            except ValueError as exc:
                raise CoreError(f"TLS inbound '{tag}': private key is not a valid unencrypted PEM ({exc}).") from exc
            if cert.public_key().public_numbers() != key.public_key().public_numbers():
                raise CoreError(
                    f"TLS inbound '{tag}': certificate and private key do NOT match.")
            days = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
            if days <= 0:
                raise CoreError(f"TLS inbound '{tag}': certificate is EXPIRED.")
            if days < 30:
                logger.warning("sing-box inbound %s TLS certificate expires in %d days", tag, days)
        import re as _re

        safe_tag = _re.sub(r"[^A-Za-z0-9_.-]+", "_", tag)
        cert_dir = str(self.settings.get("cert_dir") or
                       os.path.join(str(self.settings.get("work_dir") or "."), "certs"))
        cert_path = os.path.join(cert_dir, f"{safe_tag}.crt")
        key_path = os.path.join(cert_dir, f"{safe_tag}.key")
        if cert_pem:
            cert_text, key_text = str(cert_pem), str(key_pem)
            self._self_signed_tags.discard(tag)
        else:
            from app.utils.crypto import generate_certificate

            pair = generate_certificate()
            cert_text, key_text = pair["cert"], pair["key"]
            self._self_signed_tags.add(tag)
        os.makedirs(cert_dir, exist_ok=True)
        for path, text, mode in (
            (cert_path, cert_text, 0o644),
            (key_path, key_text, 0o600),
        ):
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    if fh.read() == text:
                        continue  # idempotent — no needless restart ripple
            # §3 L6: atomic publish (tmp + os.replace) — a direct
            # truncation killed mid-write left a broken cert/key the
            # core then refused to start with.
            _tmp = f"{path}.tmp"
            with open(_tmp, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(_tmp, path)
            os.chmod(path, mode)
        return cert_path, key_path

    async def listener_claims(self) -> list[ListenerClaim]:
        claims: list[ListenerClaim] = []
        for inbound in self._render_inbounds():
            port = int(inbound.get("listen_port") or 0)
            if not port:
                continue
            protocol = str(inbound.get("type") or "sing-box")
            if protocol in {"hysteria2", "tuic"}:
                transports = ("udp",)
            elif protocol in {"shadowsocks", "socks", "mixed"}:
                transports = ("tcp", "udp")
            else:
                transports = ("tcp",)
            for transport in transports:
                claims.append(ListenerClaim(
                    core_id=self.metadata.id, protocol=protocol,
                    transport=transport,
                    address=str(inbound.get("listen") or "0.0.0.0"),
                    port=port, label=str(inbound.get("tag") or protocol),
                ))
        return claims

    def render_config(self) -> dict[str, Any]:
        """Desired-state → full sing-box JSON (deterministic, testable)."""
        from app.platform.bandwidth import mark_for_user

        bw_outbounds = [
            {
                "type": "direct", "tag": f"zg-bw-u{account.user_id}",
                "routing_mark": mark_for_user(account.user_id),
            }
            for account in sorted(self._accounts.values(), key=lambda item: item.user_id)
        ]
        # One account per protocol may exist for the same platform user; tags
        # are user-scoped and therefore de-duplicated.
        bw_outbounds = list({item["tag"]: item for item in bw_outbounds}.values())
        bw_rules = [
            {
                "auth_user": [account.account_id],
                "action": "route", "outbound": f"zg-bw-u{account.user_id}",
            }
            for account in sorted(self._accounts.values(), key=lambda item: item.account_id)
        ]
        outbounds = [
            {"type": "direct", "tag": "direct"},
            *bw_outbounds,
            *self._native_outbounds,
        ]
        final = self.settings.get("final_outbound") or "direct"
        inbounds = self._render_inbounds()
        if any(ib.get("type") == "snell" for ib in inbounds):
            # Snell exists only in sing-box >= 1.14; an older binary
            # rejects the WHOLE config, taking every sing-box protocol
            # down with it — refuse here with the honest remedy instead.
            version = None
            probe = getattr(self._backend, "version", None)
            if callable(probe):
                try:
                    version = probe()
                except Exception:  # noqa: BLE001 — unknown != old
                    version = None
            if version:
                try:
                    parts = tuple(int(x) for x in str(version).split(".")[:3])
                except ValueError:
                    parts = ()
                if parts and parts < SNELL_MIN_VERSION:
                    raise CoreError(
                        f"Snell v5 needs sing-box >= 1.14, but the "
                        f"installed binary is v{version} — update the "
                        "sing-box core to the vendored 1.14 build from "
                        "the Cores page version picker first (other "
                        "sing-box protocols are unaffected).")
        config: dict[str, Any] = {
            # Info lines carry a shared connection context containing source
            # and authenticated account. They are parsed locally for strict
            # cross-core IP limits and never used as HWID.
            "log": {"level": "info", "timestamp": True},
            "dns": {"servers": [{"type": "local", "tag": "dns-local"}]},
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": {
                # DNS interception without the deprecated legacy `dns` special
                # outbound (removed upstream in 1.13): rule action hijack-dns
                "rules": [{"protocol": "dns", "action": "hijack-dns"},
                          *bw_rules, *self._native_rules],
                "final": final,
                "auto_detect_interface": True,
            },
        }
        config["experimental"] = {
            "clash_api": {
                # Loopback only; this API supplies source IP/connection IDs so
                # Zagros can terminate a banned source immediately.
                "external_controller": self.settings.get("clash_api", "127.0.0.1:19092"),
            }
        }
        if self.settings.get("stats_enabled") and self._v2ray_api_supported():
            config["experimental"]["v2ray_api"] = {
                "listen": self.settings["stats_api"],
                "stats": {
                    "enabled": True,
                    "inbounds": [
                        f"{ib['tag']}"
                        for ib in inbounds
                        if not ib["tag"].startswith("zg-chain-")
                        # ShadowTLS outer layer excluded: only the inner
                        # Shadowsocks inbound (account_id users) counts,
                        # so traffic folds exactly once.
                        and ib.get("type") != "shadowtls"
                    ],
                    "outbounds": ["direct"],
                    "users": sorted(self._accounts),
                },
            }
        elif self.settings.get("stats_enabled"):
            self._stats_error = (
                "this sing-box build lacks the v2ray_api build tag — "
                "per-user accounting disabled (install a with_v2ray_api build)"
            )
            if not self._stats_degrade_warned:
                logger.warning(
                    "sing-box: stats_enabled but this build lacks the v2ray_api "
                    "build tag — starting WITHOUT per-user accounting; install "
                    "a build with -tags with_v2ray_api to restore it."
                )
                self._stats_degrade_warned = True
        return config

    def _v2ray_api_supported(self) -> bool:
        """Lazy one-shot probe, cached per binary (reset after install)."""
        if self._v2ray_supported is None:
            probe = getattr(self._backend, "probe_v2ray_support", None)
            if probe is None:
                self._v2ray_supported = True  # fakes/tests without a probe: legacy behavior
            else:
                try:
                    self._v2ray_supported = bool(probe())
                except Exception as exc:  # noqa: BLE001 — never block render
                    logger.warning("sing-box v2ray_api probe failed (%s) — assuming unsupported", exc)
                    self._v2ray_supported = False
        return self._v2ray_supported

    async def _republish(self) -> None:
        rendered = self.render_config()
        await asyncio.to_thread(self._backend.apply_config, rendered)
        if await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.restart)
            await self._wait_listeners(rendered)

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    async def _repair_node_stats_binary(self) -> None:
        """Replace an old official node binary with Zagros' stats-enabled one.

        Before the vendor releases were published, standalone nodes fell back
        to upstream's official binary.  That binary runs traffic correctly but
        is compiled without ``with_v2ray_api``, so unified per-user accounting
        turns yellow.  Existing installs keep their binary across image
        upgrades; repair it once on node start instead of requiring data loss
        or a manual uninstall/reinstall.  A network/vendor outage never stops
        an already-working core — it remains explicitly degraded and retries
        on the next node restart.
        """
        if (self.settings.get("_runtime_mode") != "node"
                or not self.settings.get("stats_enabled")
                or self._v2ray_api_supported()):
            return
        installer = getattr(self._backend, "install_binary", None)
        if not callable(installer):
            return
        version = self.settings.get("release_version") or None
        logger.warning(
            "sing-box: repairing persisted official binary with the Zagros "
            "stats-enabled build%s",
            f" v{version}" if version else "",
        )
        try:
            await asyncio.to_thread(installer, version)
            self._persist_backend_executable()
            self._v2ray_supported = None
            if not self._v2ray_api_supported():
                raise CoreError(
                    "replacement sing-box binary still lacks with_v2ray_api")
        except Exception as exc:  # noqa: BLE001 — preserve existing traffic
            self._v2ray_supported = False
            logger.warning(
                "sing-box stats-enabled binary repair deferred: %s", exc)

    async def start(self) -> None:
        # fresh config goes live now — any earlier stats-listener error is
        # stale by definition (the listener field was dying on a pre-start
        # socket); the next probe-driven tick settles the verdict freshly.
        self._stats_error = None
        await self._repair_node_stats_binary()
        rendered = self.render_config()
        await asyncio.to_thread(self._backend.apply_config, rendered)
        await asyncio.to_thread(self._backend.start)
        await self._wait_listeners(rendered)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def restart(self) -> None:
        rendered = self.render_config()
        await asyncio.to_thread(self._backend.apply_config, rendered)
        await asyncio.to_thread(self._backend.restart)
        await self._wait_listeners(rendered)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        metrics = await asyncio.to_thread(self._backend.metrics) if running else None
        version = await self.version()
        return CoreStatus(
            core_id=self.metadata.id,
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=(
                HealthStatus.DEGRADED if (running and self._stats_error)
                else HealthStatus.HEALTHY if running
                else HealthStatus.UNKNOWN
            ),
            core_version=version.version,
            version_reason=version.reason,
            metrics=metrics,
            message=self._stats_error,
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    def _persist_backend_executable(self) -> None:
        """Keep the resolved persistent binary path in core settings.

        Older installs stored only ``sing-box`` even though SELF_INSTALL had
        placed the binary under ``work_dir``. Persisting the resolved path
        makes image upgrades independent of the old container's PATH.
        """
        executable = str(getattr(self._backend, "executable", "") or "").strip()
        if executable:
            self.settings["executable_path"] = executable

    async def install(self) -> None:
        """Fetch the latest sing-box release binary matching this OS/arch."""
        await asyncio.to_thread(self._backend.install_binary)
        self._persist_backend_executable()
        self._v2ray_supported = None  # binary changed: re-probe on next render

    async def update(self, version: str | None = None) -> str:
        # The chosen release has to reach the installer: it reads its pin from
        # settings, and this is the path that is given one at call time.
        await asyncio.to_thread(self._backend.install_binary, version)
        self._persist_backend_executable()
        self._v2ray_supported = None
        new_version = await asyncio.to_thread(self._backend.version) or "unknown"
        return new_version

    # (binary fetch lives in app.cores.github_install — shared by all drivers)

    async def uninstall(self, purge: bool = False) -> None:
        await asyncio.to_thread(self._backend.stop)

    # ------------------------------------------------------------------ #
    # user management (config-render strategy)
    # ------------------------------------------------------------------ #
    def _ensure_supported(self, protocol: str) -> None:
        if protocol not in _PROTOCOLS:
            raise CoreError(
                f"Protocol '{protocol}' is not supported by the sing-box core ({sorted(_PROTOCOLS)})."
            )

    @staticmethod
    def _provision_credentials(account: UserAccount) -> None:
        """Mint missing credentials IN PLACE (the settings dict is shared
        with the caller, so provisioning persists the generated material —
        the same contract the TUIC core used). No account may ever fail a
        grant for lack of credentials (batch item 10): the panel generates
        cryptographically random ones, the operator/subscription sees the
        same stored values forever after."""
        import secrets as _secrets
        import uuid as _uuid

        s = account.settings
        proto = account.protocol
        if proto in ("vless", "vmess") and not s.get("id"):
            s["id"] = str(_uuid.uuid4())
        elif proto == "tuic":
            if not (s.get("uuid") or s.get("id")):
                s["uuid"] = str(_uuid.uuid4())
            if not s.get("password"):
                s["password"] = _secrets.token_hex(16)
        elif proto in ("trojan", "shadowsocks", "hysteria2", "anytls", "shadowtls", "snell") and not s.get("password"):
            s["password"] = _secrets.token_urlsafe(18)
        elif proto in _USERPASS_PROTOCOLS:
            if not s.get("username"):
                # the panel username is unique per user and one user owns ONE
                # account per (core, protocol) — readable for manual client
                # setup; the account_id is the fallback identity for rows
                # replayed without their username
                s["username"] = str(account.username or account.account_id)
            if not s.get("password"):
                s["password"] = _secrets.token_urlsafe(18)

    def _check_userpass_aliases(self, accounts: list[UserAccount]) -> None:
        """§3 L4: two userpass-protocol accounts sharing a rendered
        username fold BOTH users' stats counters onto one account
        (the alias map is keyed by username). Refuse the collision at
        provision time instead of silently mis-billing."""
        seen: dict[str, str] = {}
        for account in accounts:
            if account.protocol not in _USERPASS_PROTOCOLS:
                continue
            username = str(account.settings.get("username")
                           or account.account_id)
            other = seen.get(username)
            if other is not None and other != account.account_id:
                raise CoreError(
                    f"sing-box username {username!r} is shared by "
                    f"accounts {other!r} and {account.account_id!r} — "
                    "their usage counters would fold together; give "
                    "each account a distinct username")
            seen[username] = account.account_id

    async def create_account(self, account: UserAccount) -> None:
        self._ensure_supported(account.protocol)
        self._check_userpass_aliases(
            [*self._accounts.values(), account])
        self._provision_credentials(account)
        account = self._normalize_account(account)
        key = account.settings.get("id") or account.settings.get("password") \
            or account.settings.get("uuid")
        if account.enabled and not key:
            raise CoreError(
                f"Account '{account.account_id}' for '{account.protocol}' is missing credentials "
                f"({sorted(_INBOUND_KEYS[account.protocol])})."
            )
        self._accounts[account.account_id] = account
        await self._republish()

    async def update_account(self, account: UserAccount) -> None:
        self._ensure_supported(account.protocol)
        self._check_userpass_aliases(
            [a for a in self._accounts.values()
             if a.account_id != account.account_id] + [account])
        self._provision_credentials(account)
        self._accounts[account.account_id] = self._normalize_account(account)
        await self._republish()

    async def delete_account(self, account_id: str) -> None:
        self._accounts.pop(account_id, None)
        self._usage.forget(account_id)
        self._online_seen.pop(account_id, None)
        await self._republish()

    async def suspend_account(self, account_id: str) -> None:
        existing = self._accounts.get(account_id)
        if existing is not None:
            self._accounts[account_id] = existing.model_copy(update={"enabled": False})
            await self._republish()

    async def resume_account(self, account: UserAccount) -> None:
        # The platform enablement writer resumes with EMPTY settings
        # (provisioning.sync_grants_enabled) — the stored account's
        # credentials are the truth; replacing them wholesale rendered
        # a user entry without its password and the resume failed
        # (live: snell-proof). Merge: stored settings under any the
        # caller actually supplied.
        existing = self._accounts.get(account.account_id)
        if existing is not None:
            merged = {**existing.settings, **account.settings}
            account = account.model_copy(update={"settings": merged})
        self._provision_credentials(account)
        self._accounts[account.account_id] = self._normalize_account(
            account.model_copy(update={"enabled": True}))
        await self._republish()

    async def sync_accounts(self, accounts: list[UserAccount]) -> None:
        """Config-render cores converge best by rebuilding user state wholesale.

        Replay-time rows come from the encrypted store and ALWAYS carry their
        credentials already; provisioning still runs defensively (a row
        written by an older build without creds gets healed, not dropped)."""
        for a in accounts:
            self._provision_credentials(a)
        self._check_userpass_aliases(
            [a for a in accounts if a.protocol in _PROTOCOLS])
        self._accounts = {
            a.account_id: self._normalize_account(a)
            for a in accounts
            if a.protocol in _PROTOCOLS
        }
        await self._republish()

    # ------------------------------------------------------------------ #
    # statistics — v2ray StatsService (experimental API)
    # ------------------------------------------------------------------ #
    def _stats_ready(self) -> bool:
        """True only when the rendered config actually carries a stats
        listener: accounting on AND this binary probe-confirmed the v2ray_api
        build tag. Anything less and there is physically nothing to dial."""
        return bool(self.settings.get("stats_enabled")) and self._v2ray_api_supported()

    async def _query_counters(self) -> dict[str, tuple[int, int]]:
        # Never dial a listener that was never rendered: the field error was
        # a raw "stats API unreachable / Connection refused" masking the real
        # cause (an upstream build without the tag). Short-circuit + keep the
        # coherent degrade message set at render time instead.
        if not self._stats_ready():
            return {}
        try:
            counters = await asyncio.to_thread(self._stats.query_user_counters)
        except Exception as exc:
            self._stats_error = (
                f"sing-box stats listener not answering on "
                f"{self.settings['stats_api']}: {exc} — the build supports the "
                f"v2ray API (probe passed) but the listener is not up; the "
                f"core may be running a stale config — restart it so the "
                f"rendered config applies."
            )
            raise
        self._stats_error = None
        return self._counters_by_account(counters)

    def _counters_by_account(self, counters: dict[str, tuple[int, int]]) -> dict[str, tuple[int, int]]:
        """The stats service keys ``user>>>…`` by the rendered user identity —
        ``name`` (= account_id) for most protocols, but ``username`` for
        naive/socks/http/mixed users. Fold those back onto account ids so
        accounting and online detection see one identity space."""
        alias: dict[str, str] = {}
        for account in self._accounts.values():
            if account.protocol in _USERPASS_PROTOCOLS:
                username = str(account.settings.get("username") or account.account_id)
                if username != account.account_id:
                    alias[username] = account.account_id
        if not alias:
            return counters
        out: dict[str, tuple[int, int]] = {}
        for key, value in counters.items():
            target = alias.get(key, key)
            if target in out:
                up, down = out[target]
                out[target] = (up + value[0], down + value[1])
            else:
                out[target] = value
        return out

    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None
    ) -> list[UsageRecord]:
        counters = await self._query_counters()
        records: list[UsageRecord] = []
        for account_id, (up_total, down_total) in counters.items():
            if account_id not in self._accounts:
                continue  # counters for removed users are never billed
            if account_ids is not None and account_id not in account_ids:
                continue
            up, down = self._usage.observe(account_id, up_total, down_total)
            records.append(UsageRecord(
                core_id=self.metadata.id, account_id=account_id,
                uplink_bytes=up, downlink_bytes=down,
            ))
        return records

    @staticmethod
    def _source_ip(value: str) -> str | None:
        """Extract a canonical IP from sing-box Socksaddr log spelling."""
        import ipaddress

        raw = value.strip().rstrip(",")
        if raw.startswith("[") and "]:" in raw:
            raw = raw[1:raw.rfind("]")]
        else:
            try:
                ipaddress.ip_address(raw)
            except ValueError:
                if raw.count(":") == 1:
                    raw = raw.rsplit(":", 1)[0]
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            return None

    def _read_source_bindings(self):
        """Parse source/account pairs sharing sing-box connection context IDs."""
        import re
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        logs = list(self._backend.logs(int(self.settings.get("log_buffer", 5000))))
        identities = {
            str(account.settings.get("username") or account.account_id): account.account_id
            for account in self._accounts.values()
        }
        identities.update({account_id: account_id for account_id in self._accounts})
        ansi = re.compile(r"\x1b\[[0-9;]*m")
        context_re = re.compile(r"\[(\d+)\s+[^\]]+\]")
        source_re = re.compile(r"inbound connection from\s+(\S+)")
        user_re = re.compile(r"\[([^\]]+)\]\s+inbound connection to\s+")
        combined_re = re.compile(r"\[([^\]]+)\]\s+inbound connection from\s+(\S+)")
        for index, original in enumerate(logs):
            # ManagedProcess keeps lines in emission order. Preserve that order
            # even when several new connections are discovered in one poll.
            event_time = now - timedelta(microseconds=len(logs) - index)
            line = ansi.sub("", str(original))
            context_match = context_re.search(line)
            context = context_match.group(1) if context_match else None
            combined = combined_re.search(line)
            if combined:
                account_id = identities.get(combined.group(1))
                ip = self._source_ip(combined.group(2))
                event = context or hashlib.sha256(line.encode()).hexdigest()
                if account_id and ip and event not in self._bound_log_events:
                    key = (account_id, ip)
                    first, _last = self._source_bindings.get(key, (event_time, event_time))
                    self._source_bindings[key] = (first, event_time)
                    self._bound_log_events.add(event)
                continue
            source = source_re.search(line)
            if source and context:
                ip = self._source_ip(source.group(1))
                if ip:
                    self._log_sources[context] = ip
            user = user_re.search(line)
            if (user and context and context in self._log_sources
                    and context not in self._bound_log_events):
                account_id = identities.get(user.group(1))
                ip = self._log_sources[context]
                if account_id:
                    key = (account_id, ip)
                    first, _last = self._source_bindings.get(key, (event_time, event_time))
                    self._source_bindings[key] = (first, event_time)
                    self._bound_log_events.add(context)
        # Bound memory while retaining enough correlation to survive quiet
        # long-lived tunnels and one missed five-second poll.
        cutoff = now.timestamp() - 3600
        self._source_bindings = {
            key: times for key, times in self._source_bindings.items()
            if times[1].timestamp() >= cutoff
        }
        return now

    async def get_online_devices(
        self, account_ids: list[str] | None = None
    ) -> list[DeviceSession]:
        """Exact source/account sessions via info-log + Clash API correlation.

        Current sing-box deliberately omits ``metadata.User`` from Clash JSON,
        while its info logs carry the user under the same connection context
        as the source. Combining those two native views keeps source identity
        honest and also supplies connection IDs for immediate termination.
        """
        now = await asyncio.to_thread(self._read_source_bindings)
        connections_getter = getattr(self._backend, "clash_connections", None)
        connections = (await asyncio.to_thread(connections_getter)
                       if callable(connections_getter) else [])
        active_ips = {
            self._source_ip(str((row.get("metadata") or {}).get("sourceIP") or ""))
            for row in connections
        }
        active_ips.discard(None)
        sessions: list[DeviceSession] = []
        for (account_id, ip), (first_seen, log_seen) in self._source_bindings.items():
            if account_ids is not None and account_id not in account_ids:
                continue
            # Empty can mean the API is briefly unavailable during restart;
            # retain very recent authenticated logs as a fail-safe. With a
            # working non-empty API, only genuinely active sources survive.
            if active_ips:
                if ip not in active_ips:
                    continue
            elif (now - log_seen).total_seconds() > 90:
                continue
            # Keep authenticated correlation alive for genuinely active
            # long-lived tunnels. Without this, a one-hour Hysteria2 session
            # would age out even though Clash still reports its source. A
            # log-only fallback is NOT refreshed or it would never expire.
            if active_ips:
                self._source_bindings[(account_id, ip)] = (first_seen, now)
            sessions.append(DeviceSession(
                core_id=self.metadata.id, account_id=account_id, ip=ip,
                connected_at=first_seen, last_activity=now,
                metadata={"identity": "source_ip",
                          "provider": "sing-box-log+clash"},
            ))
        if sessions:
            return sessions

        # Honest lower-bound fallback for binaries/configs without Clash API:
        # counters can prove presence but cannot invent a source address.
        counters = await self._query_counters()
        for account_id, (up, down) in counters.items():
            if account_id not in self._accounts:
                continue
            if account_ids is not None and account_id not in account_ids:
                continue
            previous = self._online_seen.get(account_id)
            if previous is not None and (up, down) != previous:
                sessions.append(DeviceSession(
                    core_id=self.metadata.id, account_id=account_id, ip=None,
                    last_activity=now,
                    metadata={"detection": "counter-delta heuristic"},
                ))
            self._online_seen[account_id] = (up, down)
        return sessions

    async def terminate_source_ip(self, source_ip: str) -> int:
        """Close every active sing-box connection from a newly banned IP."""
        closer = getattr(self._backend, "close_connections_from", None)
        if not callable(closer):
            return 0
        return int(await asyncio.to_thread(closer, source_ip) or 0)

    # ------------------------------------------------------------------ #
    # routing translation (ROUTING + GEO_ROUTING + PROCESS_ROUTING)
    # ------------------------------------------------------------------ #
    def _geo_ready(self) -> bool:
        return bool(self.settings.get("geoip_db") and self.settings.get("geosite_db"))

    def _rule_to_native(
        self, rule: RoutingRule, ctx: RouteContext
    ) -> tuple[dict[str, Any] | None, UnsupportedRule | None]:
        m = rule.matcher
        native: dict[str, Any] = {}
        if m.inbounds:
            native["inbound"] = m.inbounds
        for src, dst in (
            ("domains", "domain"), ("domain_suffixes", "domain_suffix"),
            ("domain_keywords", "domain_keyword"), ("domain_regexes", "domain_regex"),
            ("ip_cidrs", "ip_cidr"), ("source_ip_cidrs", "source_ip_cidr"),
            ("process_names", "process_name"), ("protocols", "protocol"),
            ("networks", "network"),
        ):
            values = getattr(m, src)
            if values:
                native[dst] = values
        if m.ports:
            native["port"] = m.ports
        if m.port_ranges:
            native["port_range"] = m.port_ranges
        if m.geosites or m.geoips:
            if not self._geo_ready():
                missing = [f for f in ("geosites", "geoips") if getattr(m, f)]
                return None, UnsupportedRule(
                    rule=rule.name, fields=missing,
                    reason="sing-box geo rules need geoip_db/geosite_db paths in core settings.",
                )
            if m.geosites:
                native["geosite"] = m.geosites
            if m.geoips:
                native["geoip"] = m.geoips

        action = rule.action
        if action is RuleAction.ALLOW:
            native.update({"action": "route", "outbound": "direct"})
        elif action is RuleAction.BLOCK:
            native["action"] = "reject"
        elif action is RuleAction.ROUTE_TO:
            if rule.outbound not in ctx.available_outbounds:
                return None, UnsupportedRule(
                    rule=rule.name, fields=["outbound"],
                    reason=f"Outbound '{rule.outbound}' is not registered in the outbound manager.",
                )
            native.update({"action": "route", "outbound": rule.outbound})
        elif action is RuleAction.DNS:
            native["action"] = "hijack-dns"
        elif action is RuleAction.REDIRECT:
            return None, UnsupportedRule(
                rule=rule.name, fields=["action"],
                reason="sing-box redirection exists only as an inbound type, not a route action.",
            )
        elif action is RuleAction.FAKE_DNS:
            return None, UnsupportedRule(
                rule=rule.name, fields=["action"],
                reason="sing-box serves fakeip via its DNS server config, not route actions.",
            )
        elif action is RuleAction.DNS_OVERRIDE:
            return None, UnsupportedRule(
                rule=rule.name, fields=["action"],
                reason="sing-box DNS overrides live in dns.rules, not route rules.",
            )
        return native, None

    async def translate_routing_rules(
        self, rules: list[RoutingRule], ctx: RouteContext
    ) -> TranslatedRoute:
        """Dry preview (no republish) used by the rule builder."""
        native: list[dict[str, Any]] = []
        applied: list[str] = []
        unsupported: list[UnsupportedRule] = []
        for rule in rules:
            translated, gap = self._rule_to_native(rule, ctx)
            if gap is not None:
                unsupported.append(gap)
            else:
                native.append(translated)
                applied.append(rule.name)
        return TranslatedRoute(core_id=self.metadata.id, applied=applied,
                               unsupported=unsupported,
                               payload={"route": {"rules": native}})

    async def deploy_routing_rules(
        self, rules: list[RoutingRule], ctx: RouteContext
    ) -> TranslatedRoute:
        native: list[dict[str, Any]] = []
        applied: list[str] = []
        unsupported: list[UnsupportedRule] = []
        for rule in rules:
            translated, gap = self._rule_to_native(rule, ctx)
            if gap is not None:
                unsupported.append(gap)
            else:
                native.append(translated)
                applied.append(rule.name)
        self._native_rules = native
        await self._republish()
        return TranslatedRoute(
            core_id=self.metadata.id, applied=applied, unsupported=unsupported,
            payload={"route": {"rules": native}},
        )

    # ------------------------------------------------------------------ #
    # outbound translation (OUTBOUND_MANAGEMENT) — sing-box's home turf
    # ------------------------------------------------------------------ #
    def _outbound_to_native(
        self, ob: Outbound
    ) -> tuple[dict[str, Any] | None, UnsupportedOutbound | None]:
        s, kind, name = ob.settings, ob.kind, ob.name

        # Native cores enter policy domains through their loopback SOCKS
        # gateways; kernel-forwarded service traffic still uses fwmark/table.
        if s.get("_policy_socks_port"):
            return {
                "type": "socks", "tag": name, "server": "127.0.0.1",
                "server_port": int(s["_policy_socks_port"]), "version": "5",
            }, None
        # Compatibility fallback for externally supplied policy managers.
        if s.get("_policy_mark") is not None:
            native = {
                "type": "direct", "tag": name,
                "routing_mark": int(s["_policy_mark"]),
            }
            if s.get("_policy_vrf"):
                native["bind_interface"] = str(s["_policy_vrf"])
            return native, None

        def need(*keys: str) -> UnsupportedOutbound | None:
            missing = [k for k in keys if s.get(k) in (None, "")]
            if missing:
                return UnsupportedOutbound(name=name, reason=f"missing settings: {', '.join(missing)}")
            return None

        if kind is OutboundKind.DIRECT:
            return {"type": "direct", "tag": name}, None
        if kind is OutboundKind.DNS:
            # the legacy `dns` special outbound is deprecated in sing-box 1.11
            # and removed in 1.13; DNS interception is built-in via the
            # hijack-dns route action, so a *named* dns target is not
            # representable — reported honestly instead of emitting a dying
            # config construct.
            return None, UnsupportedOutbound(
                name=name,
                reason="sing-box removed the legacy 'dns' special outbound; "
                       "DNS interception ships via route action 'hijack-dns' "
                       "(a named dns outbound is not representable).",
            )
        if kind in (OutboundKind.BLOCK, OutboundKind.BLACKHOLE):
            return None, UnsupportedOutbound(
                name=name, reason="sing-box has no block outbound; use routing rules with action=block/reject.",
            )
        if kind is OutboundKind.SOCKS:
            if gap := need("server", "server_port"):
                return None, gap
            native: dict[str, Any] = {"type": "socks", "tag": name, "server": s["server"],
                                      "server_port": int(s["server_port"]), "version": "5"}
            if s.get("username"):
                native.update({"username": s["username"], "password": s.get("password", "")})
            return native, None
        if kind is OutboundKind.HTTP:
            if gap := need("server", "server_port"):
                return None, gap
            native = {"type": "http", "tag": name, "server": s["server"],
                      "server_port": int(s["server_port"])}
            if s.get("username"):
                native.update({"username": s["username"], "password": s.get("password", "")})
            return native, None
        if kind is OutboundKind.VLESS:
            if gap := need("server", "server_port", "uuid"):
                return None, gap
            native = {"type": "vless", "tag": name, "server": s["server"],
                      "server_port": int(s["server_port"]), "uuid": str(s["uuid"])}
            if s.get("flow"):
                native["flow"] = s["flow"]
            # f-panel-9: TLS/REALITY + transport reach the deployed config.
            tls, transport = singbox_tls_and_transport(s)
            if tls is not None:
                native["tls"] = tls
            if transport is not None:
                native["transport"] = transport
            return native, None
        if kind is OutboundKind.VMESS:
            if gap := need("server", "server_port", "uuid"):
                return None, gap
            native = {"type": "vmess", "tag": name, "server": s["server"],
                      "server_port": int(s["server_port"]), "uuid": str(s["uuid"]),
                      "security": s.get("security", "auto"), "alter_id": 0}
            tls, transport = singbox_tls_and_transport(s)
            if tls is not None:
                native["tls"] = tls
            if transport is not None:
                native["transport"] = transport
            return native, None
        if kind is OutboundKind.TROJAN:
            if gap := need("server", "server_port", "password"):
                return None, gap
            native = {"type": "trojan", "tag": name, "server": s["server"],
                      "server_port": int(s["server_port"]), "password": s["password"]}
            tls, transport = singbox_tls_and_transport(s)
            if tls is not None:
                native["tls"] = tls
            if transport is not None:
                native["transport"] = transport
            return native, None
        if kind is OutboundKind.SHADOWSOCKS:
            if gap := need("server", "server_port", "password", "method"):
                return None, gap
            return {"type": "shadowsocks", "tag": name, "server": s["server"],
                    "server_port": int(s["server_port"]), "method": s["method"],
                    "password": s["password"]}, None
        if kind is OutboundKind.WIREGUARD:
            if gap := need("server", "server_port", "private_key", "peer_public_key", "local_address"):
                return None, gap
            local = s["local_address"]
            if isinstance(local, str):
                local = [value.strip() for value in local.split(",") if value.strip()]
            native = {"type": "wireguard", "tag": name, "server": s["server"],
                      "server_port": int(s["server_port"]), "local_address": local,
                      "private_key": s["private_key"], "peer_public_key": s["peer_public_key"]}
            if s.get("preshared_key"):
                native["pre_shared_key"] = s["preshared_key"]
            if s.get("mtu"):
                native["mtu"] = int(s["mtu"])
            if s.get("reserved"):
                native["reserved"] = s["reserved"]
            return native, None
        if kind is OutboundKind.HYSTERIA2:
            if gap := need("server", "server_port", "password"):
                return None, gap
            return {"type": "hysteria2", "tag": name, "server": s["server"],
                    "server_port": int(s["server_port"]), "password": s["password"],
                    "tls": {"enabled": True, "server_name": s.get("sni") or s["server"],
                            "insecure": bool(s.get("insecure", False))}}, None
        if kind is OutboundKind.TUIC:
            if gap := need("server", "server_port", "uuid", "password"):
                return None, gap
            return {"type": "tuic", "tag": name, "server": s["server"],
                    "server_port": int(s["server_port"]), "uuid": str(s["uuid"]),
                    "password": s["password"],
                    "congestion_control": s.get("congestion_control", "bbr"),
                    "tls": {"enabled": True, "server_name": s.get("sni") or s["server"]}}, None
        return None, UnsupportedOutbound(
            name=name, reason=f"sing-box cannot host a '{kind.value}' client outbound.",
        )

    async def deploy_outbounds(self, outbounds: list[Outbound]) -> TranslatedOutbound:
        native: list[dict[str, Any]] = []
        applied: list[str] = []
        unsupported: list[UnsupportedOutbound] = []
        for ob in outbounds:
            translated, gap = self._outbound_to_native(ob)
            if gap is not None:
                unsupported.append(gap)
            else:
                native.append(translated)
                applied.append(ob.name)
        self._native_outbounds = native
        await self._republish()
        return TranslatedOutbound(core_id=self.metadata.id, applied=applied,
                                  unsupported=unsupported, payload=native)

    # ------------------------------------------------------------------ #
    # chain ingress (CHAIN_ROUTING)
    # ------------------------------------------------------------------ #
    async def get_chain_endpoints(self) -> list[ChainEndpoint]:
        return list(self._chain_listeners.values())

    async def ensure_chain_listener(self, protocol: str, port: int) -> ChainEndpoint:
        if protocol not in ("socks", "http", "mixed"):
            raise CoreError(
                f"sing-box chain ingress supports socks/http/mixed listeners, not '{protocol}'."
            )
        key = (protocol, port)
        if key not in self._chain_listeners:
            self._chain_listeners[key] = ChainEndpoint(
                core_id=self.metadata.id, protocol=protocol, port=port
            )
            await self._republish()
        return self._chain_listeners[key]

    # ------------------------------------------------------------------ #
    # client config + delivery — composed from the RENDERED listeners so a
    # share link can never disagree with what the binary serves. Grant
    # selection (inbound_tags / excluded_inbounds) is honored per inbound;
    # the consolidated hysteria2/tuic protocols get the same treatment.
    # ------------------------------------------------------------------ #
    def _selected_inbounds(
        self, account: UserAccount
    ) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
        """(tag, native inbound, link-meta) triples this account may use.

        The render includes the account itself (temporarily, read-only):
        delivery only ever describes listeners that would actually serve the
        asking account — an account awaiting its first sync thus still gets
        a correct link set instead of an empty list."""
        injected = account.account_id not in self._accounts
        if injected:
            self._accounts = {**self._accounts, account.account_id: account}
        try:
            rendered = self.render_config()  # refreshes _studio_link_meta
        finally:
            if injected:
                self._accounts.pop(account.account_id, None)
        selected = account.settings.get("inbound_tags")
        selected = {str(t) for t in selected} if selected else None
        excluded = {str(t) for t in account.settings.get("excluded_inbounds") or []}
        out: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for ib in rendered.get("inbounds", []):
            tag = str(ib.get("tag") or "")
            if tag.startswith("zg-chain-") or tag.startswith("zg-st-inner-"):
                continue
            if ib.get("type") != account.protocol:
                continue
            if tag in excluded:
                continue
            if selected is not None and tag not in selected:
                continue
            out.append((tag, ib, dict(self._studio_link_meta.get(tag) or {})))
        return out

    def _compose_outbound(
        self, account: UserAccount, tag: str, ib: dict[str, Any],
        meta: dict[str, Any], context: Any | None = None,
    ) -> dict[str, Any]:
        """Mirror one rendered listener into a client outbound fragment
        (share-link shape consumed by ``share_url_for_outbound``)."""
        proto = str(ib["type"])
        from app.cores.delivery import resolve_delivery_host

        server = resolve_delivery_host(
            self.settings.get("advertise_host"), context, ib.get("listen"),
            allow_loopback=bool(self.settings.get("allow_loopback_advertise", False)),
        )
        if not server:
            raise CoreError(
                "no public host is available for the sing-box inbound "
                f"'{tag}' — configure advertise_host/subscription_url_prefix "
                "or fetch the subscription through its public hostname."
            )
        outbound: dict[str, Any] = {
            "type": proto, "tag": f"{tag}-svc",
            "server": server, "server_port": int(ib.get("listen_port") or 0),
        }
        if proto == "shadowtls":
            # Client chain: Shadowsocks outbound detouring through a
            # ShadowTLS v3 outbound. The share link encodes the same
            # chain as ss:// + SIP003 shadow-tls plugin; the sing-box
            # JSON form carries both outbounds (see client_config_items).
            handshake = ib.get("handshake") or {}
            host = str(handshake.get("server") or "")
            outer_password = str(account.settings["password"])
            return {
                "type": "shadowsocks", "tag": f"{tag}-svc",
                "server": server,
                "server_port": int(ib.get("listen_port") or 0),
                "method": _SHADOWTLS_INNER_METHOD,
                "password": _shadowtls_inner_password(outer_password),
                "network": "tcp",
                "detour": f"{tag}-shadowtls",
                "shadowtls": {"host": host, "password": outer_password,
                              "version": 3},
                "_detour_outbound": {
                    "type": "shadowtls", "tag": f"{tag}-shadowtls",
                    "server": server,
                    "server_port": int(ib.get("listen_port") or 0),
                    "version": 3, "password": outer_password,
                    "tls": {"enabled": True, "server_name": host,
                            "utls": {"enabled": True,
                                     "fingerprint": "chrome"}},
                },
            }
        if proto == "snell":
            # Client wire version is 4 (v5 server, same wire; sing-box
            # has no v5 client). psk = server PSK, userkey = the
            # account's own key — both required in multi-user mode.
            outbound.update({
                "version": 4,
                "psk": str(ib.get("psk") or ""),
                "userkey": str(account.settings["password"]),
                "reuse": True,
            })
            if ib.get("obfs_mode"):
                outbound["obfs_mode"] = str(ib["obfs_mode"])
                outbound["obfs_host"] = str(meta.get("_obfs_host") or "bing.com")
            outbound.pop("tls", None)
            return outbound
        # credentials — exactly what the listener expects
        if proto in ("vless", "vmess"):
            outbound["uuid"] = str(account.settings.get("id") or account.settings.get("uuid"))
            flow = meta.get("_client_flow") or account.settings.get("flow")
            if proto == "vless" and flow:
                outbound["flow"] = flow
        elif proto == "tuic":
            outbound["uuid"] = str(account.settings.get("uuid") or account.settings.get("id"))
            outbound["password"] = str(account.settings["password"])
        elif proto in _USERPASS_PROTOCOLS:
            outbound["username"] = str(account.settings.get("username") or account.account_id)
            outbound["password"] = str(account.settings["password"])
        else:  # trojan / shadowsocks / hysteria2 / anytls
            outbound["password"] = str(account.settings["password"])
            if proto == "shadowsocks":
                method = str(ib.get("method") or self.settings["ss_method"])
                outbound["method"] = self._ss_checked_method(method)
                if ib.get("password"):
                    # SIP022 multi-user form: ss:// encodes method:iPSK:uPSK
                    outbound["password"] = f"{ib['password']}:{account.settings['password']}"
        # TLS — mirror the listener (reality pubkey rides the side map)
        tls = ib.get("tls") or {}
        if tls.get("enabled"):
            tls_out: dict[str, Any] = {"enabled": True}
            if tls.get("server_name"):
                tls_out["server_name"] = tls["server_name"]
            if tls.get("alpn"):
                tls_out["alpn"] = list(tls["alpn"])
            reality = tls.get("reality") or {}
            if reality.get("enabled"):
                tls_out["reality"] = {
                    "enabled": True,
                    "public_key": str(meta.get("_reality_public_key") or ""),
                    "short_id": (reality.get("short_id") or [""])[0],
                }
            if meta.get("_self_signed_cert") or tag in self._self_signed_tags:
                tls_out["insecure"] = True
            outbound["tls"] = tls_out
        else:
            outbound["tls"] = {"enabled": False}
        # transport — mirror the listener
        transport = ib.get("transport") or {}
        net = transport.get("type")
        if net in ("ws", "httpupgrade"):
            outbound["transport"] = {
                "type": net,
                "path": transport.get("path") or "/",
                **({"headers": transport["headers"]} if transport.get("headers") else {}),
                **({"host": transport["host"]} if transport.get("host") else {}),
            }
        elif net == "grpc":
            outbound["transport"] = {
                "type": "grpc",
                "service_name": transport.get("service_name") or "",
            }
        elif net == "http":
            # the listener VERIFIES host/path/method when set — the client
            # side has to send exactly those (headers ride along as well)
            outbound["transport"] = {
                "type": "http",
                **({"path": transport["path"]} if transport.get("path") else {}),
                **({"host": transport["host"]} if transport.get("host") else {}),
                **({"method": transport["method"]} if transport.get("method") else {}),
                **({"headers": transport["headers"]} if transport.get("headers") else {}),
            }
        # protocol extras
        if proto == "hysteria2":
            # Port hopping rides only when the inbound configures it
            # (raw studio field); link emitters turn it into mport=.
            mport = (ib.get("port_hopping") or ib.get("mport")
                     or ib.get("_port_hopping") or meta.get("_port_hopping"))
            if mport:
                outbound["mport"] = str(mport)
            elif ib.get("server_ports"):
                outbound["server_ports"] = list(ib["server_ports"])
            obfs = ib.get("obfs") or {}
            if obfs.get("password"):
                outbound["obfs"] = {
                    "type": obfs.get("type") or "salamander",
                    "password": str(obfs["password"]),
                }
        if proto == "tuic":
            outbound["congestion_control"] = ib.get("congestion_control") or "bbr"
            outbound["udp_relay_mode"] = "native"
            outbound["zero_rtt_handshake"] = True
            _tls = outbound.setdefault("tls", {"enabled": True})
            if not _tls.get("alpn"):
                _tls["alpn"] = ["h3"]
        if proto in ("vless", "vmess"):
            # Native UDP: xudp muxes all UDP over one TCP stream;
            # one lost segment stalls game packets (HOL blocking).
            outbound["packet_encoding"] = ""
        if proto == "anytls" and ib.get("padding_scheme"):
            # sing-box anytls OUTBOUNDS carry the listener's padding scheme
            # (the anytls:// share link has no parameter for it, so this
            # rides the JSON/sealed payloads only — exactly like the
            # listener renders it).
            outbound["padding_scheme"] = list(ib["padding_scheme"])
        return outbound

    @staticmethod
    def _protocol_display(protocol: str) -> str:
        return {"hysteria2": "Hysteria 2", "tuic": "TUIC v5", "anytls": "AnyTLS",
                "naive": "NaïveProxy", "socks": "SOCKS5", "http": "HTTP proxy",
                "mixed": "Mixed (SOCKS5+HTTP)",
                "shadowtls": "ShadowTLS v3", "snell": "Snell v5"}.get(protocol, protocol.upper())

    async def describe_delivery(
        self, account: UserAccount, context: Any | None = None
    ) -> "DeliveryProfile":
        """One section per usable inbound (grant-filtered), each with its
        QR-able share link per protocol variant; credentials ride along once
        as a FIELDS artifact for manual client entry."""
        from app.cores.delivery import (
            ArtifactKind,
            DeliveryArtifact,
            DeliveryField,
            DeliveryProfile,
            DeliverySection,
            ShareLinkError,
            share_url_for_outbound,
        )

        self._ensure_supported(account.protocol)
        account = self._normalize_account(account)
        triples = self._selected_inbounds(account)
        display = self._protocol_display(account.protocol)
        profile = DeliveryProfile(core_id=self.metadata.id)
        if not triples:
            section = DeliverySection(
                protocol=account.protocol,
                title=f"{self.metadata.name} · {display}",
                engine="sing-box",
                artifacts=[DeliveryArtifact(
                    kind=ArtifactKind.NOTE, label="Unavailable",
                    note=(
                        f"No sing-box inbound for protocol '{account.protocol}' "
                        "is assigned to this account — select one in the user's "
                        "core access, or create a '{account.protocol}' listener "
                        "in Inbounds → Add inbound."
                    ),
                )],
            )
            profile.sections.append(section)
            return profile

        creds_fields: list[DeliveryField] = []
        if account.protocol in ("vless", "vmess", "tuic"):
            creds_fields.append(DeliveryField(
                key="uuid", label="UUID",
                value=str(account.settings.get("id") or account.settings.get("uuid")),
                secret=True))
        if account.protocol in _USERPASS_PROTOCOLS:
            creds_fields.append(DeliveryField(
                key="username", label="Username",
                value=str(account.settings.get("username") or account.account_id)))
        if account.protocol in ("trojan", "shadowsocks", "hysteria2", "tuic",
                                "anytls", "shadowtls", "snell", *_USERPASS_PROTOCOLS):
            # rows replayed without their secret must not crash the page:
            # the share link below reports the gap as a NOTE instead
            creds_fields.append(DeliveryField(
                key="password", label="Password",
                value=str(account.settings.get("password") or ""), secret=True))
        if account.protocol == "shadowsocks":
            method = str(self.settings["ss_method"])
            creds_fields.append(DeliveryField(key="method", label="Cipher", value=method))

        for index, (tag, ib, meta) in enumerate(triples):
            remark = f"{display} · {tag}"
            section = DeliverySection(
                protocol=account.protocol,
                title=f"{self.metadata.name} · {remark}",
                engine="sing-box",
                inbound_tag=tag,
            )
            outbound = self._compose_outbound(account, tag, ib, meta, context)
            try:
                link = share_url_for_outbound(outbound, remark)
            except ShareLinkError as exc:
                section.artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.NOTE, label=remark,
                    note=f"Share link unavailable: {exc}",
                ))
            else:
                section.artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.LINK, label=remark, content=link, qr=True,
                ))
            if account.protocol == "snell":
                section.artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.NOTE, label="Client apps",
                    note=(
                        "Use a sing-box app (SFA/SFI/SFM) or Hiddify with "
                        "the sing-box subscription format — Snell here is "
                        "multi-user (server PSK + your userkey), which "
                        "Clash/mihomo and v2rayNG cannot express. Surge "
                        "speaks Snell natively but has no userkey field. "
                        "Suspending a user restarts the sing-box process, "
                        "so other sing-box users reconnect briefly."
                    ),
                ))
            if account.protocol == "shadowtls":
                section.artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.NOTE, label="Client apps",
                    note=(
                        "Use Hiddify or a sing-box app (SFA/SFI/SFM) — "
                        "v2rayNG does not support ShadowTLS. Suspending a "
                        "user restarts the sing-box process, so other "
                        "sing-box users reconnect briefly."
                    ),
                ))
            if index == 0 and creds_fields:
                section.artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.FIELDS, label="Credentials (manual setup)",
                    fields=creds_fields,
                ))
            profile.sections.append(section)
        return profile

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None
    ) -> ClientConfig:
        """Sealed single-config view (first usable inbound) — kept for the
        generic ClientConfig consumers; the rich view is describe_delivery."""
        items = await self.client_config_items(account, node)
        if not items:
            raise CoreError(
                f"No sing-box inbound available for protocol '{account.protocol}' "
                "(grant selection empty or no such listener configured)."
            )
        return items[0]

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None
    ) -> list[ClientConfig]:
        """f-appinbounds-2: one sealed item per usable inbound, so several
        same-protocol listeners all appear in the app (first-inbound-only
        build_client_config keeps its contract on top of this)."""
        self._ensure_supported(account.protocol)
        account = self._normalize_account(account)
        triples = self._selected_inbounds(account)
        display = self._protocol_display(account.protocol)
        items: list[ClientConfig] = []
        for tag, ib, meta in triples:
            outbound = self._compose_outbound(account, tag, ib, meta, node)
            detour = outbound.pop("_detour_outbound", None)
            outbound.pop("shadowtls", None)  # link-only encoding aid
            outbounds = [outbound] + ([detour] if detour else [])
            items.append(ClientConfig(
                core_id=self.metadata.id,
                protocol=account.protocol,
                engine="sing-box",
                payload={"outbounds": outbounds},
                display_name=f"{display} · {tag}",
                inbound_tag=tag,
            ))
        return items



