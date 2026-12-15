"""IPsec family core: strongSwan (charon) serving IKEv2 + GRE.

One install, two chips (see ``capabilities.provider_capability``):

* **IKEv2** — per-user road-warrior access. Server authenticates with an
  X.509 certificate (panel CA by default); users authenticate with
  EAP-MSCHAPv2 username/password, provisioned as swanctl ``eap`` secrets —
  the mode every native OS client (Windows/macOS/iOS/Android/Linux)
  supports with nothing extra installed beyond trusting the CA.
* **GRE** — site-to-site tunnels between fixed endpoints. GRE has no
  users: an inbound *is* the tunnel definition, and its usage is accounted
  per inbound from kernel interface counters. This driver never invents
  per-user GRE accounts. A GRE inbound may optionally be protected by an
  IPsec transport-mode connection (PSK) on the same charon.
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
from app.cores.drivers.strongswan.backend import LocalStrongSwanBackend, gre_interface_name
from app.cores.drivers.strongswan.stats import PoolCounterTracker
from app.cores.exceptions import CoreError
from app.cores.stats import DeltaTracker, SessionUsageTracker
from app.cores.types import (
    Capability, ClientConfig, CoreFeatureCapability, CoreMetadata, CoreState,
    CoreStatus, DeviceSession, FeatureAvailability, HealthStatus, ListenerClaim,
    UsageRecord, UserAccount,
)

logger = logging.getLogger("zagros.cores.drivers.strongswan")

_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._@-]{1,190}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_IKEV2_KEYS = {"tag", "protocol", "listen", "port", "nat_port", "subnet", "dns",
               "authentication", "transport", "security"}
_GRE_KEYS = {"tag", "protocol", "local", "remote", "tunnel_local", "tunnel_remote",
             "mtu", "ipsec_protect", "ipsec_psk", "transport", "security",
             # GRE has no port/listen (IP protocol 47), but the wizard spec
             # always carries the pair (fixed port 47) — accept and ignore.
             "listen", "port",
             "interface"}  # derived on normalisation; accepted back, recomputed

DEFAULT_IKEV2_INBOUND = {
    "tag": "ikev2-default", "protocol": "ikev2", "listen": "0.0.0.0",
    "port": 500, "nat_port": 4500, "subnet": "10.78.0.0/24",
    "dns": ["1.1.1.1", "8.8.8.8"], "authentication": "EAP-MSCHAPv2",
}


def _quote(value: object) -> str:
    text = str(value)
    if any(ch in text for ch in '"\\\n\r'):
        raise CoreError("value contains characters unsafe for swanctl.conf")
    return f'"{text}"'


class StrongSwanDriver(BaseCoreDriver):
    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="strongswan",
        name="IPsec",
        description=(
            "IPsec family on strongSwan (charon): IKEv2 road-warrior users "
            "(server certificate + EAP-MSCHAPv2 per-user credentials) and GRE "
            "site-to-site tunnels (per-inbound accounting, optional IPsec "
            "transport protection). One install serves both chips."
        ),
        protocols=["ikev2", "gre"],
        accountless_protocols={"gre"},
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
                detail="IKEv2 (per-user) and GRE (site-to-site) inbounds on one charon install",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="IPsec family driver provides inbounds only",
            ),
            "gre_per_user_accounting": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="GRE is site-to-site with no user identity; usage is per-inbound",
            ),
        },
        config_schema={
            "type": "object",
            "properties": {
                "work_dir": {"type": "string"},
                "executable_path": {"type": "string"},
                "swanctl_path": {"type": "string"},
                "swanctl_dir": {"type": "string"},
                "advertise_host": {"type": "string"},
                "inbounds": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["tag", "protocol"],
                        "properties": {
                            "tag": {"type": "string", "minLength": 1},
                            "protocol": {"type": "string", "enum": ["ikev2", "gre"]},
                            # null = wizard spec without a listen
                            # (GRE ignores it; IKEv2 defaults 0.0.0.0)
                            "listen": {"type": ["string", "null"]},
                            # 500 = IKEv2, 47 = GRE's IP protocol number
                            # (the wizard's fixed "port" for a portless
                            # protocol; the driver ignores it for GRE)
                            "port": {"type": "integer", "enum": [47, 500]},
                            "nat_port": {"type": "integer", "enum": [4500]},
                            "subnet": {"type": "string"},
                            # wizard submits a comma string, the stored
                            # document a list — the driver parses both
                            "dns": {"type": ["array", "string"],
                                    "items": {"type": "string"}},
                            "authentication": {"type": "string", "enum": ["EAP-MSCHAPv2"]},
                            "local": {"type": "string"},
                            "remote": {"type": "string"},
                            "tunnel_local": {"type": "string"},
                            "tunnel_remote": {"type": "string"},
                            "mtu": {"type": "integer", "minimum": 576, "maximum": 9000},
                            "ipsec_protect": {"type": "boolean"},
                            "ipsec_psk": {"type": "string"},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/strongswan",
            "executable_path": "charon",
            "swanctl_path": "swanctl",
            "swanctl_dir": "/etc/swanctl",
            "advertise_host": "",
            "inbounds": [],
        },
        driver_version="1.0.0",
        homepage="https://strongswan.org",
        studio_inbounds_path="/inbounds",
        provides={"strongswan"},
    )

    def __init__(
        self, settings: dict[str, Any] | None = None, *, backend: Any | None = None,
    ) -> None:
        super().__init__(settings)
        inbounds = self.settings.get("inbounds")
        if not inbounds:
            self.settings["inbounds"] = [copy.deepcopy(DEFAULT_IKEV2_INBOUND)]
        else:
            self.settings["inbounds"] = copy.deepcopy(inbounds)
        self._backend = backend or LocalStrongSwanBackend(self.settings)
        self._usage = SessionUsageTracker()
        # GRE counters are CUMULATIVE per kernel interface (not session
        # scoped), so they get the DeltaTracker every other cumulative
        # core (mieru/trusttunnel/…) uses — its baseline_snapshot/restore
        # is what makes the recorder's persisted baselines restart-safe.
        self._gre_usage = DeltaTracker()
        # IKEv2 accounting: cumulative per-pool-IP nftables counters,
        # folded by epoch (owner) — see stats.PoolCounterTracker. The
        # SessionUsageTracker above now serves only the legacy IKEv2
        # fallback (used when a backend exposes no pool counters).
        self._pool = PoolCounterTracker()
        self._accounts: dict[str, UserAccount] = {}

    # ------------------------------------------------------------------ #
    # Inbound normalisation                                              #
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
                raise CoreError(f"invalid DNS address '{text}'") from exc
            result.append(text)
        return result[:2]

    def _normalize_ikev2(self, raw: dict[str, Any]) -> dict[str, Any]:
        unknown = sorted(set(raw) - _IKEV2_KEYS)
        if unknown:
            raise CoreError(f"unsupported IKEv2 inbound fields: {unknown}")
        tag = str(raw.get("tag") or "").strip()
        if not _TAG_RE.fullmatch(tag):
            raise CoreError("IKEv2 inbound tag must be 1-64 safe characters")
        if int(raw.get("port") or 500) != 500 or int(raw.get("nat_port") or 4500) != 4500:
            raise CoreError("IKEv2 ports are fixed to UDP/500 + UDP/4500 (NAT-T)")
        if raw.get("authentication") not in (None, "EAP-MSCHAPv2"):
            raise CoreError("IKEv2 user authentication is EAP-MSCHAPv2 (server uses a certificate)")
        try:
            network = ipaddress.ip_network(str(raw.get("subnet") or ""), strict=True)
        except ValueError as exc:
            raise CoreError(f"invalid IKEv2 virtual-IP subnet: {exc}") from exc
        if network.version != 4 or not network.is_private or network.num_addresses < 8:
            raise CoreError("IKEv2 subnet must be a private IPv4 network with at least 8 addresses")
        return {
            "tag": tag, "protocol": "ikev2", "listen": str(raw.get("listen") or "0.0.0.0"),
            "port": 500, "nat_port": 4500, "subnet": str(network),
            "dns": self._parse_dns(raw.get("dns") or "1.1.1.1,8.8.8.8"),
            "authentication": "EAP-MSCHAPv2",
        }

    def _normalize_gre(self, raw: dict[str, Any]) -> dict[str, Any]:
        unknown = sorted(set(raw) - _GRE_KEYS)
        if unknown:
            raise CoreError(f"unsupported GRE inbound fields: {unknown}")
        tag = str(raw.get("tag") or "").strip()
        if not _TAG_RE.fullmatch(tag):
            raise CoreError("GRE inbound tag must be 1-64 safe characters")

        def _ip(value: Any, field: str) -> str:
            try:
                return str(ipaddress.ip_address(str(value or "")))
            except ValueError as exc:
                raise CoreError(f"GRE {field} must be an IPv4 address") from exc

        local = _ip(raw.get("local"), "local")
        remote = _ip(raw.get("remote"), "remote")
        if local == remote:
            raise CoreError("GRE local and remote endpoints must differ")

        def _tunnel(value: Any, field: str) -> tuple[str, int]:
            text = str(value or "")
            try:
                iface = ipaddress.ip_interface(text)
            except ValueError as exc:
                raise CoreError(f"GRE {field} must be an IPv4 address/prefix") from exc
            if iface.version != 4:
                raise CoreError(f"GRE {field} must be IPv4")
            return str(iface.ip), iface.network.prefixlen

        tunnel_local, prefix = _tunnel(raw.get("tunnel_local"), "tunnel_local")
        tunnel_remote, prefix2 = _tunnel(raw.get("tunnel_remote"), "tunnel_remote")
        if prefix != prefix2:
            raise CoreError("GRE tunnel_local/tunnel_remote prefixes must match")
        if tunnel_local == tunnel_remote:
            raise CoreError("GRE tunnel endpoints must differ")
        protect = bool(raw.get("ipsec_protect"))
        psk = str(raw.get("ipsec_psk") or "")
        if protect and len(psk) < 8:
            raise CoreError("GRE ipsec_protect requires ipsec_psk of at least 8 characters")
        if psk and any(ch in psk for ch in '"\\\n\r'):
            raise CoreError("GRE ipsec_psk contains unsafe characters")
        return {
            "tag": tag, "protocol": "gre", "local": local, "remote": remote,
            "tunnel_local": f"{tunnel_local}/{prefix}",
            "tunnel_remote": f"{tunnel_remote}/{prefix}",
            "mtu": int(raw.get("mtu") or 1400),
            "ipsec_protect": protect, "ipsec_psk": psk,
            "interface": gre_interface_name(tag),
        }

    def _normalize_inbound(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise CoreError("IPsec inbound must be an object")
        protocol = raw.get("protocol")
        if protocol == "ikev2":
            return self._normalize_ikev2(raw)
        if protocol == "gre":
            return self._normalize_gre(raw)
        raise CoreError("IPsec family accepts only protocol='ikev2' or 'gre'")

    def _inbounds(self) -> list[dict[str, Any]]:
        return [self._normalize_inbound(row) for row in self.settings.get("inbounds") or []]

    def _ikev2_inbounds(self) -> list[dict[str, Any]]:
        return [row for row in self._inbounds() if row["protocol"] == "ikev2"]

    def _gre_inbounds(self) -> list[dict[str, Any]]:
        return [row for row in self._inbounds() if row["protocol"] == "gre"]

    # ------------------------------------------------------------------ #
    # Studio                                                             #
    # ------------------------------------------------------------------ #
    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        rows = (document or {}).get("inbounds") or []
        if not isinstance(rows, list):
            return ["IPsec inbounds must be an array"]
        try:
            normalized = [self._normalize_inbound(row) for row in rows]
        except CoreError as exc:
            return [str(exc)]
        tags = [row["tag"] for row in normalized]
        if len(tags) != len(set(tags)):
            return ["IPsec inbound tags must be unique"]
        if sum(1 for row in normalized if row["protocol"] == "ikev2") > 1:
            return ["one charon serves a single IKEv2 listener (UDP/500+4500)"]
        remotes = [row["remote"] for row in normalized if row["protocol"] == "gre"]
        if len(remotes) != len(set(remotes)):
            return ["GRE tunnels are demultiplexed by remote endpoint; remotes must be unique"]
        return []

    def export_config_document(self) -> dict[str, Any]:
        return {"inbounds": copy.deepcopy(self.settings.get("inbounds") or [])}

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        rows = (document or {}).get("inbounds") or []
        old_settings = copy.deepcopy(self.settings)
        old_gre = ({row["tag"]: row for row in self._gre_inbounds()}
                   if not errors else {})
        was_running = await asyncio.to_thread(self._backend.is_running)
        try:
            self.settings["inbounds"] = [self._normalize_inbound(row) for row in rows]
            await asyncio.to_thread(self._materialize)
            if was_running:
                await asyncio.to_thread(self._backend.load_config)
                await asyncio.to_thread(self._sync_gre, old_gre)
        except Exception:
            self.settings.clear()
            self.settings.update(old_settings)
            await asyncio.to_thread(self._materialize)
            if was_running:
                await asyncio.to_thread(self._backend.load_config)
            raise

    def _sync_gre(
        self, previous: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Converge kernel GRE interfaces on the configured inbounds.

        ``previous`` maps tag → the inbound row as it was BEFORE the
        edit being applied. A GRE kernel interface cannot be retargeted
        in place (``ip link add`` is skipped for an existing interface,
        so its local/remote are frozen at creation): when an edit changes
        a tunnel's endpoints the interface must be torn down and
        recreated with the new parameters, or the panel would claim the
        new endpoints while the kernel keeps forwarding to the old peer.
        Unchanged tunnels only get the idempotent ensure.
        """
        previous = previous or {}
        current = {row["tag"]: row for row in self._gre_inbounds()}
        for tag in set(previous) - set(current):
            self._backend.remove_gre_tunnel(tag)
        for tag, row in current.items():
            old = previous.get(tag)
            if old is not None and (
                old.get("local") != row["local"]
                or old.get("remote") != row["remote"]
            ):
                self._backend.remove_gre_tunnel(tag)
            self._backend.ensure_gre_tunnel(row)

    # ------------------------------------------------------------------ #
    # swanctl rendering                                                  #
    # ------------------------------------------------------------------ #
    def _server_id(self) -> str:
        return str(self.settings.get("advertise_host") or "").strip() or "zagros-ipsec"

    def render_swanctl_conf(self) -> str:
        lines: list[str] = ["# Zagros-owned swanctl configuration.", "connections {"]
        for row in self._ikev2_inbounds():
            name = f"ikev2-{row['tag']}"
            lines += [
                f"    {name} {{",
                "        version = 2",
                "        proposals = chacha20poly1305-prfsha256-curve25519,aes128gcm16-prfsha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,default",
                "        fragmentation = yes",
                "        mobike = yes",
                "        dpd_delay = 30s",
                "        rekey_time = 4h",
                f"        local_addrs = {row['listen']}",
                f"        pools = pool-{row['tag']}",
                "        local {",
                "            auth = pubkey",
                "            certs = server.crt",
                f"            id = {_quote(self._server_id())}",
                "        }",
                "        remote {",
                "            auth = eap-mschapv2",
                "            eap_id = %any",
                "        }",
                "        children {",
                f"            net-{row['tag']} {{",
                "                local_ts = 0.0.0.0/0",
                "                esp_proposals = chacha20poly1305,aes128gcm16,aes256-sha256-modp2048,aes128-sha256-modp2048,default",
                "                dpd_action = clear",
                "            }",
                "        }",
                "    }",
            ]
        for row in self._gre_inbounds():
            if not row["ipsec_protect"]:
                continue
            name = f"gre-{row['tag']}"
            lines += [
                f"    {name} {{",
                "        version = 2",
                f"        local_addrs = {row['local']}",
                f"        remote_addrs = {row['remote']}",
                "        local { auth = psk }",
                "        remote { auth = psk }",
                "        children {",
                f"            gre-{row['tag']} {{",
                "                mode = transport",
                f"                local_ts = {row['local']}/32[gre]",
                f"                remote_ts = {row['remote']}/32[gre]",
                "                start_action = trap",
                "            }",
                "        }",
                "    }",
            ]
        lines += ["}", "pools {"]
        for row in self._ikev2_inbounds():
            dns = ", ".join(row["dns"])
            lines += [
                f"    pool-{row['tag']} {{",
                f"        addrs = {row['subnet']}",
                f"        dns = {dns}",
                "    }",
            ]
        lines += ["}", "secrets {"]
        for account_id in sorted(self._accounts):
            account = self._accounts[account_id]
            if not account.enabled or account.protocol != "ikev2":
                continue
            self._validate_account(account)
            # The section NAME must be a bare swanctl.conf token: platform
            # account ids look like "4.proof-user.ikev2" and a dot in a
            # section name is a hard syntax error that makes swanctl
            # reject the WHOLE file (no connections/pools/secrets load).
            # The exact id stays in the quoted `id =` value, which is
            # what charon matches the EAP identity against.
            section = "eap-" + re.sub(r"[^A-Za-z0-9_-]", "_", account_id)
            lines += [
                f"    {section} {{",
                f"        id = {_quote(account_id)}",
                f"        secret = {_quote(account.settings['password'])}",
                "    }",
            ]
        for row in self._gre_inbounds():
            if row["ipsec_protect"]:
                lines += [
                    f"    ike-gre-{row['tag']} {{",
                    f"        id = {row['remote']}",
                    f"        secret = {_quote(row['ipsec_psk'])}",
                    "    }",
                ]
        lines += ["}", ""]
        return "\n".join(lines)

    def _materialize(self) -> None:
        pki = self._backend.read_pki() if hasattr(self._backend, "read_pki") else {}
        material = {
            "ca_crt": pki.get("ca_crt", ""), "server_crt": pki.get("server_crt", ""),
            "server_key": pki.get("server_key", ""),
        }
        self._backend.configure(self.render_swanctl_conf(), material)

    # ------------------------------------------------------------------ #
    # Lifecycle                                                          #
    # ------------------------------------------------------------------ #
    async def install(self) -> None:
        await asyncio.to_thread(self._backend.install_packages)
        await asyncio.to_thread(self._backend.verify_installation)
        await asyncio.to_thread(self._backend.ensure_pki, self._server_id())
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
        if not self._inbounds():
            raise CoreError("configure an IPsec inbound before starting")
        await asyncio.to_thread(self._backend.ensure_pki, self._server_id())
        self._materialize()
        await asyncio.to_thread(self._backend.start)
        await asyncio.to_thread(self._sync_gre)

    async def stop(self) -> None:
        for row in self._gre_inbounds():
            await asyncio.to_thread(self._backend.remove_gre_tunnel, row["tag"])
        await asyncio.to_thread(self._backend.stop)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        version = await self.version()
        health = HealthStatus.UNKNOWN
        metrics = None
        if running:
            try:
                sessions = await asyncio.to_thread(self._backend.list_sessions)
                metrics = await asyncio.to_thread(self._backend.metrics)
                metrics.active_sessions = len(sessions)
                metrics.active_accounts = len({s.account_id for s in sessions})
                health = HealthStatus.HEALTHY
            except CoreError:
                health = HealthStatus.DEGRADED
        return CoreStatus(
            core_id="strongswan",
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=health, core_version=version.version,
            version_reason=version.reason, metrics=metrics,
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line

    async def listener_claims(self) -> list[ListenerClaim]:
        claims: list[ListenerClaim] = []
        for _row in self._ikev2_inbounds():
            claims += [
                ListenerClaim(core_id="strongswan", protocol="ikev2", transport="udp",
                              address="0.0.0.0", port=500, label="IKEv2 IKE SA (UDP/500)"),
                ListenerClaim(core_id="strongswan", protocol="ikev2-natt", transport="udp",
                              address="0.0.0.0", port=4500, label="IKEv2 NAT-T (UDP/4500)"),
            ]
        # GRE itself is IP protocol 47 — it has no port, so it cannot be
        # represented as a ListenerClaim; see provider_capability().
        return claims

    # ------------------------------------------------------------------ #
    # Server identity federation                                         #
    # ------------------------------------------------------------------ #
    def export_identity(self) -> dict[str, str]:
        pki = self._backend.read_pki() if hasattr(self._backend, "read_pki") else {}
        return {name: value for name, value in pki.items() if value}

    def import_identity(self, material: dict[str, str]) -> list[str]:
        if not material:
            return []
        applied = self._backend.store_pki(material)
        self._materialize()
        return applied

    # ------------------------------------------------------------------ #
    # Accounts (IKEv2 only — GRE has no users)                           #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _validate_account(account: UserAccount) -> None:
        if account.protocol == "gre":
            raise CoreError(
                "GRE is site-to-site: it has no per-user accounts; the tunnel "
                "is defined entirely by its inbound")
        if account.protocol != "ikev2":
            raise CoreError("IPsec core accepts only protocol='ikev2' accounts")
        if not _ACCOUNT_RE.fullmatch(account.account_id):
            raise CoreError("IKEv2 account id contains unsupported characters")
        password = str(account.settings.get("password") or "")
        if not password or len(password) > 256 or any(ch in password for ch in "\r\n\0\"\\"):
            raise CoreError("IKEv2 account password is missing or unsafe")

    @staticmethod
    def _ensure_password(account: UserAccount) -> None:
        if not account.settings.get("password"):
            account.settings["password"] = secrets.token_urlsafe(24)

    async def _publish_accounts(self) -> None:
        await asyncio.to_thread(self._materialize)
        await asyncio.to_thread(self._backend.load_config)

    def account_teardown_capability(self) -> str:
        return "targeted"

    async def create_account(self, account: UserAccount) -> None:
        if account.protocol == "gre":
            raise CoreError(
                "GRE is site-to-site: it has no per-user accounts; the tunnel "
                "is defined entirely by its inbound")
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
                await asyncio.to_thread(self._backend.terminate_account, account.account_id)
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
            await asyncio.to_thread(self._backend.terminate_account, account_id)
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
            if account.protocol == "gre":
                continue  # site-to-site: nothing per-user to reconcile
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
    # Usage tracker persistence (recorder baselines)                     #
    # ------------------------------------------------------------------ #
    def usage_tracker_snapshot(
        self, account_ids: list[str] | None = None,
    ) -> dict[str, tuple[int, int]]:
        """Merged tracker cursors for the recorder to persist.

        IKEv2 pool-tracker cursors are keyed ``<account>::ikev2::<ip>``
        (the recorder persists them per account — its restore path
        matches the ``strongswan:<account>::`` prefix — so a panel
        restart resumes every pool IP's epoch exactly where the last
        folded read left it: no replay, no loss). GRE DeltaTracker
        cursors are keyed by their ``gre:<tag>`` account ids. The two
        key spaces are disjoint.
        """
        pool = self._pool.snapshot()
        if account_ids is not None:
            wanted = set(account_ids)
            pool = {key: totals for key, totals in pool.items()
                    if key.split("::")[0] in wanted}
        gre = self._gre_usage.baseline_snapshot(
            list(account_ids) if account_ids is not None else None)
        merged = dict(pool)
        merged.update({str(key): (int(totals[0]), int(totals[1]))
                       for key, totals in gre.items()})
        return merged

    def restore_usage_baselines(self, baselines: dict) -> None:
        """Hand persisted baselines back to their trackers, partitioned
        by key space: ``::ikev2::`` keys to the pool tracker, ``gre:``
        keys to the GRE DeltaTracker — a panel restart resumes both
        from their last folded values instead of re-emitting history."""
        items = {str(key): (int(totals[0]), int(totals[1]))
                 for key, totals in (baselines or {}).items()}
        pool = {key: totals for key, totals in items.items()
                if "::ikev2::" in key}
        if pool:
            self._pool.restore(pool)
        gre = {key: totals for key, totals in items.items()
               if key.startswith("gre:")}
        if gre:
            self._gre_usage.restore(gre)

    # ------------------------------------------------------------------ #
    # Usage + online                                                     #
    # ------------------------------------------------------------------ #
    async def _ikev2_pool_totals(self) -> dict[str, list[int]] | None:
        """Fold nftables pool counters into per-account deltas.

        Returns None when the backend exposes no pool counters (test
        fakes, or nft unavailable on this read) — the caller then falls
        back to legacy live-SA polling for that read.
        """
        pool_counters = getattr(self._backend, "pool_counters", None)
        if pool_counters is None:
            return None
        counters = await asyncio.to_thread(pool_counters)
        if counters is None:
            logger.warning(
                "strongswan: nftables pool counters unavailable; "
                "falling back to live-SA polling for this read")
            return None
        sessions: list[Any] = []
        leases: dict[str, str] = {}
        if await asyncio.to_thread(self._backend.is_running):
            sessions = await asyncio.to_thread(self._backend.list_sessions)
            list_leases = getattr(self._backend, "list_pool_leases", None)
            if list_leases is not None:
                leases = await asyncio.to_thread(list_leases)
        live: dict[str, Any] = {}
        for session in sessions:
            if session.state == "ESTABLISHED" and session.virtual_ip:
                live[session.virtual_ip] = session
        totals: dict[str, list[int]] = {}
        for ip in sorted(counters):
            session = live.get(ip)
            owner = (session.account_id if session is not None
                     else leases.get(ip) or self._pool.owner_of(ip))
            session_up = session.bytes_in if session is not None else 0
            session_down = session.bytes_out if session is not None else 0
            for account_id, up, down in self._pool.observe(
                    ip, owner, counters[ip][0], counters[ip][1],
                    session_uplink=session_up, session_downlink=session_down):
                bucket = totals.setdefault(account_id, [0, 0])
                bucket[0] += up
                bucket[1] += down
        return totals

    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        records: list[UsageRecord] = []
        wanted = set(account_ids) if account_ids is not None else None
        # IKEv2: per-user, from the persistent nftables pool counters —
        # a session that bursts and disconnects inside one poll window
        # still folds its full bytes, because the counters (and charon's
        # offline lease naming their owner) outlive the SA.
        totals = await self._ikev2_pool_totals()
        if totals is None:
            # Legacy fallback (backends without pool counters): live
            # CHILD_SA counters keyed by IKE SA id. Lossy for burst
            # sessions — that is exactly what the pool counters fix.
            totals = {}
            if await asyncio.to_thread(self._backend.is_running):
                sessions = await asyncio.to_thread(self._backend.list_sessions)
                for session in sessions:
                    if session.state != "ESTABLISHED":
                        continue
                    up, down = self._usage.poll(
                        f"ike:{session.ike_id}", session.bytes_in, session.bytes_out)
                    bucket = totals.setdefault(session.account_id, [0, 0])
                    bucket[0] += up
                    bucket[1] += down
        for account_id in sorted(totals):
            if wanted is not None and account_id not in wanted:
                continue
            up, down = totals[account_id]
            if up or down:
                records.append(UsageRecord(
                    core_id="strongswan", account_id=account_id,
                    uplink_bytes=up, downlink_bytes=down))
        # GRE: per-INBOUND records (account_id "gre:<tag>") — GRE traffic
        # belongs to the tunnel, not to any user. Emitted on an unfiltered
        # read, or when the inbound's synthetic id is explicitly requested
        # (the recorder requests exactly the ids it will fold: owned user
        # accounts + inbound_usage_account_ids()). A per-user filtered
        # read that does not name the inbound never sees them as users.
        for row in self._gre_inbounds():
            account_id = f"gre:{row['tag']}"
            if wanted is not None and account_id not in wanted:
                continue
            counters = await asyncio.to_thread(self._backend.gre_counters, row["tag"])
            if counters is None:
                continue
            up, down = self._gre_usage.observe(account_id, counters[0], counters[1])
            if up or down:
                records.append(UsageRecord(
                    core_id="strongswan", account_id=account_id,
                    uplink_bytes=up, downlink_bytes=down))
        return records

    # ------------------------------------------------------------------ #
    # Inbound-level usage plumbing (GRE)                                 #
    # ------------------------------------------------------------------ #
    def inbound_usage_account_ids(self) -> list[str]:
        """GRE tunnels are ownerless by design: their usage ids are the
        inbound-level ids the recorder folds onto the inbound/core."""
        return [f"gre:{row['tag']}" for row in self._gre_inbounds()]

    async def get_online_devices(
        self, account_ids: list[str] | None = None,
    ) -> list[DeviceSession]:
        wanted = set(account_ids) if account_ids is not None else None
        now = datetime.now(timezone.utc)
        devices: list[DeviceSession] = []
        if await asyncio.to_thread(self._backend.is_running):
            sessions = await asyncio.to_thread(self._backend.list_sessions)
            for session in sessions:
                if session.state != "ESTABLISHED":
                    continue
                if wanted is not None and session.account_id not in wanted:
                    continue
                devices.append(DeviceSession(
                    core_id="strongswan", account_id=session.account_id,
                    ip=session.remote_host or None,
                    connected_at=datetime.fromtimestamp(
                        now.timestamp() - session.established_seconds, tz=timezone.utc),
                    last_activity=now,
                    metadata={"virtual_ip": session.virtual_ip,
                              "ike_id": session.ike_id, "protocol": "ikev2"},
                ))
        if wanted is None:
            for row in self._gre_inbounds():
                if await asyncio.to_thread(self._backend.gre_is_up, row["tag"]):
                    devices.append(DeviceSession(
                        core_id="strongswan", account_id=f"gre:{row['tag']}",
                        ip=row["remote"], last_activity=now,
                        metadata={"protocol": "gre", "model": "site-to-site",
                                  "interface": row["interface"],
                                  "tunnel_remote": row["tunnel_remote"]},
                    ))
        return devices

    # ------------------------------------------------------------------ #
    # Delivery                                                           #
    # ------------------------------------------------------------------ #
    def _delivery_values(
        self, account: UserAccount, context: DeliveryContext | None = None,
    ) -> tuple[str, dict[str, Any]]:
        if account.protocol == "gre":
            raise CoreError(
                "GRE is site-to-site: there is no per-user client material; "
                "configure the peer router with the inbound's endpoints")
        self._validate_account(account)
        inbounds = self._ikev2_inbounds()
        if not inbounds:
            raise CoreError("configure an IKEv2 inbound before delivering client material")
        listener = inbounds[0]
        host = resolve_delivery_host(
            self.settings.get("advertise_host"), context,
            fallback=listener["listen"], allow_loopback=False,
        )
        if not host:
            raise CoreError("IKEv2 public advertise host is not configured")
        return host, listener

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
    ) -> ClientConfig:
        host, listener = self._delivery_values(account, node)
        pki = self._backend.read_pki() if hasattr(self._backend, "read_pki") else {}
        return ClientConfig(
            core_id="strongswan", protocol="ikev2", engine="ikev2",
            payload={
                "server": host, "port": 500, "nat_port": 4500,
                "username": account.account_id,
                "password": account.settings["password"],
                "authentication": "EAP-MSCHAPv2",
                "server_auth": "certificate", "server_identity": host,
                "ca_cert": pki.get("ca_crt", ""),
                "inbound": listener["tag"],
            },
            display_name=f"IKEv2 · {listener['tag']}",
            inbound_tag=listener["tag"],
        )

    async def describe_delivery(
        self, account: UserAccount, context: DeliveryContext | None = None,
    ) -> DeliveryProfile:
        host, listener = self._delivery_values(account, context)
        pki = self._backend.read_pki() if hasattr(self._backend, "read_pki") else {}
        artifacts = [
            DeliveryArtifact(
                kind=ArtifactKind.FIELDS, label="IKEv2 credentials",
                fields=[
                    DeliveryField(key="server", label="Server", value=host),
                    DeliveryField(key="type", label="VPN type", value="IKEv2"),
                    DeliveryField(key="username", label="Username", value=account.account_id),
                    DeliveryField(key="password", label="Password",
                                  value=str(account.settings["password"]), secret=True),
                    DeliveryField(key="authentication", label="Authentication",
                                  value="Username/password (EAP-MSCHAPv2)"),
                ],
            ),
            DeliveryArtifact(
                kind=ArtifactKind.NOTE, label="Setup",
                note=(
                    "Built into Windows, macOS, iOS and Android: add a VPN "
                    "connection of type IKEv2 with the server and credentials "
                    "above. If the device does not trust the server "
                    "certificate, install the CA certificate file first."
                ),
            ),
        ]
        if pki.get("ca_crt"):
            artifacts.insert(1, DeliveryArtifact(
                kind=ArtifactKind.FILE, label="CA certificate",
                content=pki["ca_crt"], filename="zagros-ipsec-ca.crt",
                mime="application/x-x509-ca-cert",
            ))
        return DeliveryProfile(
            core_id="strongswan",
            sections=[DeliverySection(
                protocol="ikev2", title="IKEv2", engine="ikev2",
                inbound_tag=listener["tag"],
                note="UDP/500 + UDP/4500 · server certificate · EAP-MSCHAPv2",
                artifacts=artifacts,
            )],
        )
