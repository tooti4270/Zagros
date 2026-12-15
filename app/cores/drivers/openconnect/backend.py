"""Local ocserv runtime boundary for the OpenConnect core.

One ocserv process, one listener (TCP+UDP on the same port for TLS/DTLS),
a plain-auth passwd file rendered by the driver, a TLS server certificate
(panel-generated with openssl, or operator-supplied), the occtl socket for
live sessions, and a disconnect script feeding the accounting ledger with
ocserv's authoritative per-session finals.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any, Sequence

from app.cores.drivers.openconnect.stats import OcservSession, parse_occtl_users
from app.cores.exceptions import CoreError
from app.cores.pki import desired_sans, san_drift
from app.cores.process import ManagedProcess
from app.cores.types import CoreMetrics

_PACKAGE_SETS: tuple[tuple[str, list[str]], ...] = (
    ("apt-get", ["ocserv", "iproute2", "openssl"]),
    ("dnf", ["ocserv", "iproute", "openssl"]),
    ("yum", ["ocserv", "iproute", "openssl"]),
    ("pacman", ["ocserv", "iproute2", "openssl"]),
    ("apk", ["ocserv", "iproute2", "openssl"]),
)


class LocalOpenConnectBackend:
    def __init__(self, settings: dict[str, Any], *, runner: Any | None = None) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or "/var/lib/zagros/cores/openconnect")
        self.executable = str(settings.get("executable_path") or "ocserv")
        self.occtl_path = str(settings.get("occtl_path") or "occtl")
        self.config_path = os.path.join(self.work_dir, "ocserv.conf")
        self.passwd_path = os.path.join(self.work_dir, "ocpasswd")
        self.socket_path = os.path.join(self.work_dir, "ocserv.sock")
        self.occtl_socket_path = os.path.join(self.work_dir, "occtl.sock")
        self.hook_path = os.path.join(self.work_dir, "disconnect-hook.py")
        self.accounting_path = os.path.join(self.work_dir, "accounting.sqlite3")
        self.cert_path = os.path.join(self.work_dir, "server.crt")
        self.key_path = os.path.join(self.work_dir, "server.key")
        self.pid_path = os.path.join(self.work_dir, "ocserv.pid")
        self._runner = runner
        self._proc: ManagedProcess | None = None

    def _ensure_dir(self) -> None:
        Path(self.work_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.work_dir, 0o700)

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

    def version(self) -> str | None:
        binary = shutil.which(self.executable) or (
            self.executable if os.path.isfile(self.executable) else None)
        if not binary:
            return None
        result = self._run([binary, "--version"], check=False)
        # Real banner: "OpenConnect VPN Server 1.3.0" — there is no
        # literal "ocserv" token in it, so accept both shapes.
        match = re.search(r"(?:ocserv|openconnect vpn server)\s+([0-9]+(?:\.[0-9]+){1,3})",
                          (result.stdout or "") + (result.stderr or ""), re.IGNORECASE)
        return match.group(1) if match else None

    def verify_installation(self) -> None:
        if self.version() is None:
            raise CoreError("ocserv binary is not installed or returned no version")

    # ------------------------------------------------------------------ #
    # TLS + password hashing                                             #
    # ------------------------------------------------------------------ #
    def ensure_server_cert(self, server_id: str) -> dict[str, str]:
        """Self-signed server cert; reissue on SAN drift (key preserved).

        Identities: advertised host, its resolved IP(s), stable fallback.
        Operator-supplied cert paths always win and are never touched.
        """
        configured_cert = str(self.settings.get("server_cert_path") or "")
        configured_key = str(self.settings.get("server_key_path") or "")
        if configured_cert and configured_key:
            return {"cert_path": configured_cert, "key_path": configured_key}
        self._ensure_dir()
        identities = [server_id, "zagros-openconnect"]
        if not os.path.isfile(self.key_path) or san_drift(self.cert_path, identities):
            if shutil.which("openssl") is None:
                raise CoreError("openssl is required to generate the ocserv server certificate")
            san = ",".join(desired_sans(identities))
            if os.path.isfile(self.key_path):
                self._run(["openssl", "req", "-x509", "-key", self.key_path,
                           "-out", self.cert_path, "-sha256", "-days", "825",
                           "-subj", f"/CN={server_id}",
                           "-addext", f"subjectAltName={san}"])
            else:
                self._run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes",
                           "-keyout", self.key_path, "-out", self.cert_path,
                           "-sha256", "-days", "825", "-subj", f"/CN={server_id}",
                           "-addext", f"subjectAltName={san}"])
            os.chmod(self.key_path, 0o600)
        return {"cert_path": self.cert_path, "key_path": self.key_path}

    def hash_password(self, password: str) -> str:
        """SHA-512 crypt hash for the ocserv plain passwd file.

        The password travels over stdin (``openssl passwd -stdin``), never
        through argv where other processes could read it.
        """
        if shutil.which("openssl") is None:
            raise CoreError("openssl is required to hash ocserv passwords")
        result = self._run(["openssl", "passwd", "-6", "-stdin"],
                           input_text=password + "\n")
        hashed = (result.stdout or "").strip()
        if not hashed.startswith("$6$"):
            raise CoreError("openssl did not produce a SHA-512 crypt hash")
        return hashed

    # ------------------------------------------------------------------ #
    # config materialisation                                             #
    # ------------------------------------------------------------------ #
    def configure(self, config: str, passwd: str, hook_script: str) -> None:
        self._ensure_dir()
        self._atomic_write(self.config_path, config, 0o600)
        self._atomic_write(self.passwd_path, passwd, 0o600)
        self._atomic_write(self.hook_path, hook_script, 0o700)

    # ------------------------------------------------------------------ #
    # forwarding / NAT for the client pool                               #
    # ------------------------------------------------------------------ #
    def _pool_subnets(self) -> list[str]:
        subnets: list[str] = []
        for row in self.settings.get("inbounds") or []:
            if isinstance(row, dict):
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

        ocserv terminates tunnels on its own tun device; without these
        rules the host's default FORWARD DROP policy silently eats
        every client packet and the pool subnet has no egress NAT —
        clients connect (CSTP+DTLS up, address assigned) but pass zero
        traffic. Every other tunnel core in this panel installs the
        equivalent rules (wireguard PostUp hooks, openvpn, strongSwan);
        ocserv must too. Insertions are -C-guarded for idempotency.
        """
        if shutil.which("iptables") is None and self._runner is None:
            return
        iface = self._default_iface() if install else None
        for subnet in self._pool_subnets():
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
    # lifecycle                                                          #
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        if self.is_running():
            raise CoreError("ocserv process is already running")
        self._ensure_dir()
        self._proc = ManagedProcess(
            [self.executable, "-c", self.config_path, "-f"], cwd=self.work_dir)
        self._proc.start()
        self._forwarding(install=True)

    def stop(self) -> None:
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
        if os.path.isdir(self.work_dir):
            shutil.rmtree(self.work_dir, ignore_errors=False)

    # ------------------------------------------------------------------ #
    # occtl                                                              #
    # ------------------------------------------------------------------ #
    def sessions(self) -> list[OcservSession]:
        if not self.is_running():
            return []
        result = self._run(
            [self.occtl_path, "-s", self.occtl_socket_path, "--json", "show", "users"],
            check=False)
        return parse_occtl_users(result.stdout or "")

    def disconnect_account(self, account_id: str) -> None:
        if not self.is_running():
            return
        self._run([self.occtl_path, "-s", self.occtl_socket_path,
                   "disconnect", "user", account_id], check=False)
