"""Local strongSwan (charon) runtime boundary for the IPsec family core.

Runtime model, mirroring the other daemon drivers:

* charon is a panel-managed child process started with our own
  ``strongswan.conf`` (``STRONGSWAN_CONF``), so the vici socket and logging
  are deterministic.
* Provisioning is file-based swanctl: the driver renders one
  ``swanctl.conf`` (connections + pools + eap/ike secrets) which the backend
  materialises into the swanctl config directory (``swanctl.conf`` +
  ``x509/`` + ``x509ca/`` + ``private/``) and loads with
  ``swanctl --load-all`` — no daemon restart for user changes.
* The server certificate is a panel CA + server cert generated with openssl
  on first install (or operator-supplied cert/key paths in settings).
* GRE tunnels are plain kernel interfaces created with ``ip link``;
  counters come from ``ip -s -j link``.
* IKEv2 accounting counters live in a driver-owned nftables table
  (``inet zagros_ikev2``): one cumulative counter pair per pool IP on the
  forward hook, installed at start, preserved across restarts, removed
  only on purge — so usage survives SA teardown (swanctl's live CHILD_SA
  counters do not, and polling them loses burst-session tails).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Sequence

from app.cores.drivers.strongswan.stats import (
    IkeSession, parse_ip_link_counters, parse_nft_pool_counters,
    parse_swanctl_pool_leases, parse_swanctl_raw,
)
from app.cores.exceptions import CoreError
from app.cores.pki import desired_sans, san_drift
from app.cores.process import ManagedProcess
from app.cores.types import CoreMetrics

# Debian/Ubuntu package names: charon + swanctl + the EAP plugins.
# Debian 13 split the plugin set three ways (Ubuntu keeps a coarser
# split, but all of these package names exist there too):
#   libcharon-extra-plugins   — eap-identity/aka/md5/tls/ttls, xauth-eap
#   libcharon-extauth-plugins — eap-mschapv2 (this core's ONLY user auth)
#   libstrongswan-extra-plugins — sha2/hmac/kdf/gmp/aes/curve25519 crypto
# Without the last two the install "succeeds" and charon runs, yet no
# IKE proposal can match (no sha2) and no user can authenticate (no
# eap-mschapv2) — the core reports healthy while serving nothing.
_PACKAGE_SETS: tuple[tuple[str, list[str]], ...] = (
    ("apt-get", ["strongswan", "strongswan-swanctl", "libcharon-extra-plugins",
                 "libcharon-extauth-plugins", "libstrongswan-extra-plugins",
                 "iproute2", "openssl", "nftables"]),
    ("dnf", ["strongswan", "iproute", "openssl", "nftables"]),
    ("yum", ["strongswan", "iproute", "openssl", "nftables"]),
    ("pacman", ["strongswan", "iproute2", "openssl", "nftables"]),
    ("apk", ["strongswan", "iproute2", "openssl", "nftables"]),
)

# Driver-owned nftables accounting for the IKEv2 pools. One cumulative
# counter pair per pool IP in a forward chain; the table is installed at
# core start, is NEVER torn down with an SA (that persistence is the
# whole point — swanctl live counters die with the SA and lose burst
# tails), survives charon/panel restarts, and is removed only on purge.
NFT_TABLE = "zagros_ikev2"
NFT_CHAIN = "forward"
# One rule pair per pool IP; pools are road-warrior ranges (/24 default).
# Beyond this the per-IP rule model is the wrong tool — fail loudly
# instead of rendering tens of thousands of rules.
MAX_POOL_COUNTER_IPS = 2048


def pool_counter_addresses(subnets: Sequence[str]) -> list[str]:
    """Every usable host address of every IKEv2 pool subnet, in order."""
    addresses: list[str] = []
    for subnet in subnets:
        network = ipaddress.ip_network(str(subnet), strict=False)
        if network.version != 4:
            raise CoreError(f"IKEv2 pool subnet must be IPv4: {subnet}")
        addresses.extend(str(host) for host in network.hosts())
    if len(addresses) > MAX_POOL_COUNTER_IPS:
        raise CoreError(
            f"IKEv2 pools span {len(addresses)} addresses; per-IP nftables "
            f"accounting supports at most {MAX_POOL_COUNTER_IPS} — shrink "
            "the pool subnet")
    return addresses


def render_pool_counter_ruleset(subnets: Sequence[str]) -> str:
    """The full ``nft -f`` ruleset defining the accounting table."""
    lines = [
        f"table inet {NFT_TABLE} {{",
        f"    chain {NFT_CHAIN} {{",
        "        type filter hook forward priority -10; policy accept;",
    ]
    for address in pool_counter_addresses(subnets):
        lines.append(f"        ip saddr {address} counter")
        lines.append(f"        ip daddr {address} counter")
    lines += ["    }", "}", ""]
    return "\n".join(lines)


def gre_interface_name(tag: str) -> str:
    """Deterministic ≤15-char kernel interface name for a GRE inbound tag."""
    digest = hashlib.sha256(tag.encode("utf-8")).hexdigest()[:8]
    return f"zggre{digest}"


class LocalStrongSwanBackend:
    def __init__(self, settings: dict[str, Any], *, runner: Any | None = None) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or "/var/lib/zagros/cores/strongswan")
        self.swanctl_dir = str(settings.get("swanctl_dir") or "/etc/swanctl")
        self.charon_path = str(settings.get("executable_path") or "charon")
        self.swanctl_path = str(settings.get("swanctl_path") or "swanctl")
        self.strongswan_conf_path = os.path.join(self.work_dir, "strongswan.conf")
        self.swanctl_conf_path = os.path.join(self.work_dir, "swanctl.conf")
        self.pki_dir = os.path.join(self.work_dir, "pki")
        self.pid_path = os.path.join(self.work_dir, "charon.pid")
        self._runner = runner
        self._proc: ManagedProcess | None = None

    # ------------------------------------------------------------------ #
    # filesystem helpers                                                 #
    # ------------------------------------------------------------------ #
    def _ensure_dir(self, path: str, mode: int = 0o700) -> None:
        Path(path).mkdir(parents=True, exist_ok=True, mode=mode)
        os.chmod(path, mode)

    @staticmethod
    def _atomic_write(path: str, content: str, mode: int) -> None:
        parent = os.path.dirname(path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _run(
        self, argv: list[str], *, input_text: str | None = None,
        check: bool = True, timeout: int = 30,
    ) -> subprocess.CompletedProcess[str]:
        if self._runner is not None:
            return self._runner.run(argv, input_text=input_text, check=check, timeout=timeout)
        result = subprocess.run(
            argv, input=input_text, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=timeout, check=False,
        )
        if check and result.returncode:
            detail = (result.stderr or result.stdout or "command failed").strip()
            raise CoreError(f"{os.path.basename(argv[0])} failed: {detail[-500:]}")
        return result

    # ------------------------------------------------------------------ #
    # install / version                                                  #
    # ------------------------------------------------------------------ #
    def install_packages(self) -> str:
        for manager, packages in _PACKAGE_SETS:
            if shutil.which(manager):
                if manager == "apt-get":
                    self._run(["apt-get", "update"], timeout=600)
                    return self._run(["apt-get", "install", "-y", *packages], timeout=600)
                if manager in ("dnf", "yum"):
                    return self._run([manager, "install", "-y", *packages], timeout=600)
                if manager == "pacman":
                    return self._run(["pacman", "-S", "--noconfirm", *packages], timeout=600)
                return self._run(["apk", "add", *packages], timeout=600)
        raise CoreError("no supported package manager found (apt/dnf/yum/pacman/apk).")

    def _charon_binary(self) -> str | None:
        configured = self.charon_path
        if os.path.isfile(configured):
            return configured
        found = shutil.which(configured)
        if found:
            return found
        for candidate in ("/usr/lib/ipsec/charon", "/usr/libexec/ipsec/charon",
                          "/usr/lib/strongswan/charon"):
            if os.path.isfile(candidate):
                return candidate
        return None

    def version(self) -> str | None:
        ipsec = shutil.which("ipsec") or ("/usr/sbin/ipsec" if os.path.isfile("/usr/sbin/ipsec") else None)
        if not ipsec:
            return None
        result = self._run([ipsec, "--version"], check=False)
        match = re.search(r"strongSwan\s+([0-9]+(?:\.[0-9]+){1,3})",
                          (result.stdout or "") + (result.stderr or ""))
        return match.group(1) if match else None

    def verify_installation(self) -> None:
        if self._charon_binary() is None:
            raise CoreError("strongSwan charon binary is not installed")
        if shutil.which(self.swanctl_path) is None and not os.path.isfile(self.swanctl_path):
            raise CoreError("swanctl is not installed (strongswan-swanctl package)")

    # ------------------------------------------------------------------ #
    # PKI — panel CA + server certificate                                #
    # ------------------------------------------------------------------ #
    def pki_paths(self) -> dict[str, str]:
        return {
            "ca_key": os.path.join(self.pki_dir, "ca.key"),
            "ca_crt": os.path.join(self.pki_dir, "ca.crt"),
            "server_key": os.path.join(self.pki_dir, "server.key"),
            "server_crt": os.path.join(self.pki_dir, "server.crt"),
        }

    def ensure_pki(self, server_id: str) -> dict[str, str]:
        """Panel CA + server cert; reissue server cert on SAN drift.

        Identities: advertised host, its resolved IP(s), and the stable
        fallback name — clients verify against whichever they dialled.
        The CA (and server key) are preserved across reissues so already
        delivered CA material stays valid.
        """
        paths = self.pki_paths()
        self._ensure_dir(self.pki_dir)
        identities = [server_id, "zagros-ipsec"]
        need_ca = not (os.path.isfile(paths["ca_key"]) and os.path.isfile(paths["ca_crt"]))
        need_key = not os.path.isfile(paths["server_key"])
        need_cert = san_drift(paths["server_crt"], identities)
        if need_ca or need_key or need_cert:
            if shutil.which("openssl") is None:
                raise CoreError("openssl is required to generate the IPsec server certificate")
            if need_ca:
                self._run(["openssl", "genrsa", "-out", paths["ca_key"], "3072"])
                self._run(["openssl", "req", "-x509", "-new", "-nodes", "-key", paths["ca_key"],
                           "-sha256", "-days", "3650", "-out", paths["ca_crt"],
                           "-subj", "/CN=Zagros IPsec CA"])
                need_cert = True
            if need_key:
                self._run(["openssl", "genrsa", "-out", paths["server_key"], "3072"])
                need_cert = True
            if need_cert:
                san = ",".join(desired_sans(identities))
                ext_path = os.path.join(self.pki_dir, "server.ext")
                self._atomic_write(
                    ext_path,
                    # 1.3.6.1.5.5.7.3.17 is the iKEIntermediate EKU — numeric
                    # OID because OpenSSL 3.5 dropped the friendly name.
                    f"subjectAltName={san}\nextendedKeyUsage=serverAuth,1.3.6.1.5.5.7.3.17\n", 0o600)
                self._run(["openssl", "req", "-new", "-key", paths["server_key"],
                           "-out", os.path.join(self.pki_dir, "server.csr"),
                           "-subj", f"/CN={server_id}"])
                self._run(["openssl", "x509", "-req", "-in", os.path.join(self.pki_dir, "server.csr"),
                           "-CA", paths["ca_crt"], "-CAkey", paths["ca_key"],
                           "-CAcreateserial", "-sha256", "-days", "825",
                           "-out", paths["server_crt"], "-extfile", ext_path])
            for private in ("ca_key", "server_key"):
                os.chmod(paths[private], 0o600)
        return {
            name: Path(path).read_text(encoding="utf-8")
            for name, path in paths.items() if name.endswith("_crt")
        }

    def store_pki(self, material: dict[str, str]) -> list[str]:
        """Adopt master-node PKI material (identity federation)."""
        paths = self.pki_paths()
        self._ensure_dir(self.pki_dir)
        applied: list[str] = []
        for name, path in paths.items():
            value = material.get(name) or material.get(os.path.basename(path)) or ""
            if value:
                self._atomic_write(path, value, 0o600 if name.endswith("_key") else 0o644)
                applied.append(name)
        return applied

    def read_pki(self) -> dict[str, str]:
        """Existing PKI contents (empty strings when not generated yet)."""
        out: dict[str, str] = {}
        for name, path in self.pki_paths().items():
            try:
                out[name] = Path(path).read_text(encoding="utf-8")
            except OSError:
                out[name] = ""
        return out

    # ------------------------------------------------------------------ #
    # config materialisation                                             #
    # ------------------------------------------------------------------ #
    def render_strongswan_conf(self) -> str:
        return "\n".join([
            "# Zagros-owned strongSwan configuration.",
            "charon {",
            "    load_modular = yes",
            # Lossy-path IKE: fragment big IKE messages instead of
            # relying on IP fragmentation; gentler retransmits.
            "    ike_fragmentation = yes",
            "    retransmit_tries = 8",
            "    retransmit_timeout = 3.0",
            "    retransmit_base = 1.4",
            "    plugins {",
            "        kernel-netlink {",
            "            mtu = 1280",
            "        }",
            "    }",
            "    plugins {",
            "        include /etc/strongswan.d/charon/*.conf",
            "    }",
            "}",
            "include /etc/strongswan.d/*.conf",
            "",
        ])

    def configure(self, swanctl_conf: str, pki: dict[str, str]) -> None:
        """Materialise strongswan.conf + the swanctl tree atomically."""
        self._ensure_dir(self.work_dir)
        self._atomic_write(self.strongswan_conf_path, self.render_strongswan_conf(), 0o600)
        self._atomic_write(self.swanctl_conf_path, swanctl_conf, 0o600)
        # swanctl resolves certs/keys relative to its config directory.
        for sub in ("", "x509", "x509ca", "private"):
            self._ensure_dir(os.path.join(self.swanctl_dir, sub) if sub else self.swanctl_dir)
        self._atomic_write(os.path.join(self.swanctl_dir, "swanctl.conf"), swanctl_conf, 0o600)
        if pki.get("ca_crt"):
            self._atomic_write(os.path.join(self.swanctl_dir, "x509ca", "ca.crt"),
                               pki["ca_crt"], 0o644)
        if pki.get("server_crt"):
            self._atomic_write(os.path.join(self.swanctl_dir, "x509", "server.crt"),
                               pki["server_crt"], 0o644)
        server_key = pki.get("server_key") or ""
        if server_key:
            self._atomic_write(os.path.join(self.swanctl_dir, "private", "server.key"),
                               server_key, 0o600)

    def load_config(self) -> None:
        """(Re)load connections/pools/secrets into the running charon.

        swanctl exits 111 (printing its usage text) while charon's vici
        socket is not yet accepting — which is exactly the moment
        start() calls this, right after spawning charon. Retry for a
        bounded window instead of failing every cold start (and, with
        it, everything start() still had to do afterwards).
        """
        if not self.is_running():
            return
        deadline = time.monotonic() + 20.0
        while True:
            result = self._run([self.swanctl_path, "--load-all"],
                               check=False, timeout=60)
            if result.returncode == 0:
                return
            if time.monotonic() >= deadline:
                detail = (result.stderr or result.stdout
                          or "command failed").strip()
                raise CoreError(f"swanctl failed: {detail[-500:]}")
            time.sleep(0.5)

    # ------------------------------------------------------------------ #
    # process lifecycle                                                  #
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # forwarding / NAT for the IKEv2 pools                              #
    # ------------------------------------------------------------------ #
    def _ikev2_subnets(self) -> list[str]:
        subnets: list[str] = []
        for row in self.settings.get("inbounds") or []:
            if isinstance(row, dict) and row.get("protocol") == "ikev2":
                subnet = str(row.get("subnet") or "").strip()
                if subnet and subnet not in subnets:
                    subnets.append(subnet)
        return subnets

    def _default_iface(self) -> str | None:
        result = self._run(["ip", "route", "show", "default"], check=False)
        for line in (result.stdout or "").splitlines():
            parts = line.split()
            if parts[:1] == ["default"] and "dev" in parts:
                return parts[parts.index("dev") + 1]
        return None

    def _iptables(self, args: list[str], *, check: bool = True) -> bool:
        result = self._run(["iptables", "-w", *args], check=False)
        if check and result.returncode != 0:
            raise CoreError(
                f"iptables {' '.join(args)} failed: "
                f"{(result.stderr or result.stdout or '').strip()}")
        return result.returncode == 0

    def _forwarding(self, *, install: bool) -> None:
        """Pool-subnet FORWARD accepts + egress MASQUERADE.

        charon decapsulates IKEv2 traffic in-kernel; without these rules
        the host's default FORWARD DROP policy silently eats every
        client packet and there is no NAT for the pool subnet — clients
        authenticate and establish SAs but pass zero traffic. Every
        other tunnel core in this panel installs the equivalent rules
        (wireguard PostUp hooks, openvpn); strongSwan must too. Rules
        are inserted with -C checks so restarts stay idempotent.
        """
        if shutil.which("iptables") is None and self._runner is None:
            return
        iface = self._default_iface() if install else None
        for subnet in self._ikev2_subnets():
            for args in (["FORWARD", "-s", subnet, "-j", "ACCEPT"],
                         ["FORWARD", "-d", subnet, "-j", "ACCEPT"]):
                if install:
                    if not self._iptables(["-C", *args], check=False):
                        self._iptables(["-A", *args])
                else:
                    self._iptables(["-D", *args], check=False)
            if install and iface:
                args = ["POSTROUTING", "-s", subnet, "-o", iface,
                        "-j", "MASQUERADE"]
                if not self._iptables(["-t", "nat", "-C", *args], check=False):
                    self._iptables(["-t", "nat", "-A", *args])
            elif not install:
                # iface unknown at stop time is fine: delete by the same
                # shape against every candidate is overkill — the rule
                # carries the subnet, so find it via the nat listing.
                result = self._run(
                    ["iptables", "-w", "-t", "nat", "-S", "POSTROUTING"],
                    check=False)
                for line in (result.stdout or "").splitlines():
                    parts = line.split()
                    if ("-A" in parts and subnet in parts
                            and "MASQUERADE" in parts):
                        self._iptables(
                            ["-t", "nat", "-D", *parts[1:]], check=False)

    # ------------------------------------------------------------------ #
    # nftables pool accounting (persists across SA teardown)             #
    # ------------------------------------------------------------------ #
    def pool_counters(self) -> dict[str, tuple[int, int]] | None:
        """Cumulative per-pool-IP counters, or None when unavailable.

        None (table missing / nft failing / unparseable) is NOT zero: the
        driver falls back to legacy live-SA polling for that read rather
        than folding a fabricated zero baseline over real state.
        """
        if shutil.which("nft") is None and self._runner is None:
            return None
        result = self._run(
            ["nft", "-j", "list", "chain", "inet", NFT_TABLE, NFT_CHAIN],
            check=False)
        if result.returncode != 0:
            return None
        return parse_nft_pool_counters(result.stdout or "")

    def ensure_pool_counters(self) -> None:
        """Install the accounting table for the configured pool subnets.

        Idempotent AND counter-preserving: when the live table already
        covers exactly the configured addresses it is left untouched, so
        restarts never reset the cumulative counters. A changed pool
        shape rebuilds the table (counters restart at zero — the
        tracker's reset handling folds that generation correctly).
        """
        subnets = self._ikev2_subnets()
        if shutil.which("nft") is None and self._runner is None:
            if subnets:
                raise CoreError(
                    "nftables (nft) is required for IKEv2 accounting; "
                    "install the nftables package")
            return
        if not subnets:
            self.remove_pool_counters()
            return
        desired = set(pool_counter_addresses(subnets))
        current = self.pool_counters()
        if current is not None and set(current) == desired:
            return
        self.remove_pool_counters()
        self._run(["nft", "-f", "-"],
                  input_text=render_pool_counter_ruleset(subnets))

    def remove_pool_counters(self) -> None:
        self._run(["nft", "delete", "table", "inet", NFT_TABLE], check=False)

    def list_pool_leases(self) -> dict[str, str]:
        """``{virtual_ip: account_id}`` from charon's pool leases.

        Includes OFFLINE leases (identities whose SA already ended) —
        the attribution source for burst sessions never seen live.
        """
        if not self.is_running():
            return {}
        result = self._run([self.swanctl_path, "--list-pools"], check=False)
        if result.returncode != 0:
            return {}
        return parse_swanctl_pool_leases(result.stdout or "")

    def start(self) -> None:
        if self.is_running():
            raise CoreError("strongSwan charon is already running")
        binary = self._charon_binary()
        if binary is None:
            raise CoreError("strongSwan charon binary is not installed")
        self._ensure_dir(self.work_dir)
        # Accounting table goes in BEFORE charon spawns; a failure here
        # is loud (start fails, nothing half-started) rather than
        # silently lossy accounting.
        self.ensure_pool_counters()
        env = dict(os.environ)
        env["STRONGSWAN_CONF"] = self.strongswan_conf_path
        self._proc = ManagedProcess([binary], cwd=self.work_dir, env=env)
        self._proc.start()
        self.load_config()
        self._forwarding(install=True)

    def stop(self) -> None:
        # NOTE: the nftables accounting table is deliberately NOT removed
        # here — its cumulative counters must outlive charon so the
        # recorder can still fold the tail of sessions that ended with
        # (or just before) the stop. Only purge() removes it.
        self._forwarding(install=False)
        if self._proc is not None:
            self._proc.stop()
        self._proc = None

    def is_running(self) -> bool:
        if self._proc and self._proc.is_running:
            return True
        try:
            if os.path.isfile(self.pid_path):
                pid = int(Path(self.pid_path).read_text(encoding="ascii").strip())
                if pid > 0:
                    os.kill(pid, 0)
                    return True
        except (OSError, ValueError):
            pass
        return False

    def metrics(self) -> CoreMetrics:
        return self._proc.metrics() if self._proc else CoreMetrics()

    def logs(self, tail: int = 200) -> Sequence[str]:
        return self._proc.logs(tail) if self._proc else []

    def purge(self) -> None:
        self.stop()
        self.remove_pool_counters()
        if os.path.isdir(self.work_dir):
            shutil.rmtree(self.work_dir, ignore_errors=False)

    # ------------------------------------------------------------------ #
    # live state                                                         #
    # ------------------------------------------------------------------ #
    def list_sessions(self) -> list[IkeSession]:
        if not self.is_running():
            return []
        result = self._run([self.swanctl_path, "--list-sas", "--raw"], check=False)
        return parse_swanctl_raw(result.stdout or "")

    def terminate_account(self, account_id: str) -> None:
        if not self.is_running():
            return
        for session in self.list_sessions():
            if session.account_id == account_id and session.ike_id:
                self._run([self.swanctl_path, "--terminate", "--ike-id", session.ike_id],
                          check=False)

    # ------------------------------------------------------------------ #
    # GRE kernel interfaces                                              #
    # ------------------------------------------------------------------ #
    def _gre_forwarding(self, name: str, *, install: bool) -> None:
        # GRE payload traffic is kernel-forwarded between the tunnel
        # interface and the egress interface; the host FORWARD policy
        # (DROP under Docker) eats it without per-interface accepts.
        if shutil.which("iptables") is None and self._runner is None:
            return
        for args in (["FORWARD", "-i", name, "-j", "ACCEPT"],
                     ["FORWARD", "-o", name, "-j", "ACCEPT"]):
            if install:
                if not self._iptables(["-C", *args], check=False):
                    self._iptables(["-A", *args])
            else:
                self._iptables(["-D", *args], check=False)

    def ensure_gre_tunnel(self, spec: dict[str, Any]) -> None:
        name = gre_interface_name(str(spec["tag"]))
        local, remote = str(spec["local"]), str(spec["remote"])
        existing = self._run(["ip", "-j", "link", "show", "dev", name], check=False)
        if existing.returncode != 0:
            self._run(["ip", "link", "add", name, "type", "gre",
                       "local", local, "remote", remote, "ttl", "255"])
        self._run(["ip", "link", "set", name, "mtu", str(int(spec.get("mtu") or 1400)), "up"])
        tunnel_local = str(spec["tunnel_local"])
        # `ip -j addr show` renders the address and its prefix separately,
        # so the CIDR form ("10.99.0.1/30") never appears in its output —
        # membership tests must use the bare address or every re-apply
        # tries to add the address again and dies with EADDRNOTAVAIL.
        bare_local = tunnel_local.split("/")[0]
        current = self._run(["ip", "-j", "addr", "show", "dev", name], check=False)
        if bare_local not in (current.stdout or ""):
            self._run(["ip", "addr", "add", tunnel_local, "peer", str(spec["tunnel_remote"]),
                       "dev", name], check=False)
            # addr add with peer needs the bare address form on some iproute
            # versions; fall back to the plain form when the peer form failed.
            check = self._run(["ip", "-j", "addr", "show", "dev", name], check=False)
            if bare_local not in (check.stdout or ""):
                self._run(["ip", "addr", "add", tunnel_local, "dev", name])
        self._gre_forwarding(name, install=True)

    def remove_gre_tunnel(self, tag: str) -> None:
        name = gre_interface_name(tag)
        self._gre_forwarding(name, install=False)
        self._run(["ip", "link", "delete", name], check=False)

    def gre_counters(self, tag: str) -> tuple[int, int] | None:
        name = gre_interface_name(tag)
        result = self._run(["ip", "-s", "-j", "link", "show", "dev", name], check=False)
        if result.returncode != 0:
            return None
        return parse_ip_link_counters(result.stdout or "")

    def gre_is_up(self, tag: str) -> bool:
        name = gre_interface_name(tag)
        result = self._run(["ip", "-j", "link", "show", "dev", name], check=False)
        if result.returncode != 0:
            return False
        try:
            rows = json.loads(result.stdout or "[]")
        except ValueError:
            return False
        return bool(rows) and "UP" in (rows[0].get("flags") or [])
