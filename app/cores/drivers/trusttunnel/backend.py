"""Local TrustTunnel endpoint runtime boundary.

Upstream: github.com/TrustTunnel/TrustTunnel (AdGuard team, Rust,
Apache-2.0). The server binary is ``trusttunnel_endpoint``. Zagros runs
one endpoint process per inbound, each in its own sub-directory of the
core work dir holding the THREE TOML files the endpoint takes
(``vpn.toml``, ``hosts.toml``, ``credentials.toml``) plus the TLS
cert/key pair it serves.

Install: the pinned upstream release tarball, verified against the
SHA-256 recorded here (TrustTunnel v1.3.1; GitHub release asset digests,
re-verified by download 2026-11-28) via
:func:`app.cores.github_install.install_from_github`.

Accounting surface (probed live against v1.3.1 upstream): the endpoint's
metrics address (loopback only, ``per_client_metrics = true``) serves
``GET /clients`` — a JSON array of per-user rows with process-lifetime
cumulative counters. DIRECTION IS SWAPPED in v1.3.1 versus upstream's
own docs: a controlled download moved ``inbound``, an upload moved
``outbound`` — so ``inbound`` = bytes TO the client (panel downlink) and
``outbound`` = bytes FROM the client (panel uplink). The parser here
folds with that empirical mapping; if a future pin fixes the labels,
flip it here. The same rows carry ``sessions`` counts but the account
row's ``ip`` is null while sessions are live (address/session data lands
on an anonymous row), so per-user IP attribution is NOT possible and
is never fabricated.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import urllib.request
import zlib
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError
from app.cores.process import ManagedProcess

TT_VERSION = "1.3.1"
TT_TAG = "v1.3.1"
TT_REPO = "TrustTunnel/TrustTunnel"
#: pinned tarball SHA-256 per host arch (GitHub release asset digests)
TT_TARBALL_SHA256 = {
    "amd64": "29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97",
    "arm64": "b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238",
}
_RUST_TRIPLE = {"amd64": "x86_64", "arm64": "aarch64"}
_SAFE_TAG = re.compile(r"[^A-Za-z0-9._-]+")


def inbound_slug(tag: str) -> str:
    return _SAFE_TAG.sub("-", str(tag or "trusttunnel")).strip("-") or "trusttunnel"


def metrics_port_for(tag: str) -> int:
    """Loopback metrics port of one inbound's endpoint (deterministic)."""
    return 31000 + (zlib.crc32(str(tag).encode()) % 2000)


def toml_quote(value: str) -> str:
    """Render a string as a TOML basic string (escaped, never raw)."""
    out = ['"']
    for ch in str(value):
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def resolve_hostname(inbound: dict[str, Any], advertise_host: str = "") -> str:
    """Effective TLS hostname: inbound hostname, else a DNS advertise
    host, else ``localhost``. An IP literal can never be a TLS SNI
    (rustls discards it and the endpoint drops the connection), so IPs
    fall back to localhost — clients pin the generated cert and still
    dial the IP from the link's address field."""
    import ipaddress

    for candidate in (inbound.get("hostname"), advertise_host,
                      inbound.get("listen")):
        host = str(candidate or "").strip()
        if not host or host in ("0.0.0.0", "::", "*"):
            continue
        try:
            ipaddress.ip_address(host)
            continue  # IP literal — not usable as SNI
        except ValueError:
            return host
    return "localhost"


def render_trusttunnel_configs(
    inbound: dict[str, Any], accounts: list[dict[str, Any]], *,
    work_dir_for: Any, advertise_host: str = "",
) -> dict[str, str]:
    """Render one inbound's three endpoint TOML files.

    ``accounts`` = [{'account_id','password'}] (enabled only, passed by
    the driver); passwordless accounts are omitted — the endpoint cannot
    authenticate them. ``vpn.toml`` MUST carry ``[listen_protocols]``
    with all three subsections in v1.3.1: the endpoint refuses to start
    without the section and its HTTP/1 codec panics per request without
    the http1 subsection (the metrics server rides that codec).
    """
    tag = str(inbound.get("tag") or f"trusttunnel-{inbound['port']}")
    directory = str(work_dir_for(tag))
    listen = str(inbound.get("listen") or "0.0.0.0")
    users = sorted(
        ({"name": str(a["account_id"]), "password": str(a["password"])}
         for a in accounts if a.get("password")),
        key=lambda u: u["name"])
    port = int(inbound["port"])
    vpn = (
        f"listen_address = {toml_quote(f'{listen}:{port}')}\n"
        "ipv6_available = false\n"
        "allow_private_network_connections = false\n"
        f"credentials_file = {toml_quote(os.path.join(directory, 'credentials.toml'))}\n"
        "\n[metrics]\n"
        f"address = {toml_quote(f'127.0.0.1:{metrics_port_for(tag)}')}\n"
        "request_timeout_secs = 3\n"
        "per_client_metrics = true\n"
        "\n[listen_protocols.http1]\n"
        "upload_buffer_size = 262144\n"
        "\n[listen_protocols.http2]\n"
        "initial_connection_window_size = 16777216\n"
        # 128KB stream window capped one h2 stream at ~8 Mbps on a
        # 120 ms Iran path; 4 MB window + 256 KB frames lift that.
        "initial_stream_window_size = 4194304\n"
        "max_concurrent_streams = 1000\n"
        "max_frame_size = 262144\n"
        "header_table_size = 65536\n"
        "\n[listen_protocols.quic]\n"
        "recv_udp_payload_size = 1350\n"
        "send_udp_payload_size = 1350\n"
        "initial_max_data = 104857600\n"
        "initial_max_stream_data_bidi_local = 4194304\n"
        "initial_max_stream_data_bidi_remote = 4194304\n"
        "initial_max_stream_data_uni = 4194304\n"
        "initial_max_streams_bidi = 4096\n"
        "initial_max_streams_uni = 4096\n"
        "max_connection_window = 25165824\n"
        "max_stream_window = 16777216\n"
        "disable_active_migration = true\n"
        "enable_early_data = true\n"
        "message_queue_capacity = 4096\n"
    )
    hosts = (
        "[[main_hosts]]\n"
        f"hostname = {toml_quote(resolve_hostname(inbound, advertise_host))}\n"
        f"cert_chain_path = {toml_quote(os.path.join(directory, 'cert.pem'))}\n"
        f"private_key_path = {toml_quote(os.path.join(directory, 'key.pem'))}\n"
    )
    cred = "".join(
        f"[[client]]\nusername = {toml_quote(u['name'])}\n"
        f"password = {toml_quote(u['password'])}\n\n" for u in users)
    return {"vpn.toml": vpn, "hosts.toml": hosts, "credentials.toml": cred}


def check_trusttunnel_configs(files: dict[str, str], *,
                               require_users: bool = True) -> None:
    vpn = files.get("vpn.toml", "")
    for section in ("[listen_protocols.http1]", "[listen_protocols.http2]",
                    "[listen_protocols.quic]"):
        if section not in vpn:
            raise CoreError(f"trusttunnel vpn.toml is missing {section}")
    if "[[main_hosts]]" not in files.get("hosts.toml", ""):
        raise CoreError("trusttunnel hosts.toml has no [[main_hosts]] entry")
    if require_users and "[[client]]" not in files.get("credentials.toml", ""):
        raise CoreError("trusttunnel credentials.toml has no users")


def parse_trusttunnel_clients(text: str) -> tuple[dict[str, tuple[int, int]],
                                                  dict[str, int]]:
    """Parse GET /clients → ({account: (up, down)}, {account: sessions}).

    Direction mapping is the EMPIRICAL v1.3.1 one (see module docstring):
    endpoint ``inbound`` → panel downlink, ``outbound`` → panel uplink.
    Anonymous rows (empty username) are skipped — they carry the
    unattributed session/address half and must never be billed.
    """
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise CoreError(f"unparsable trusttunnel /clients JSON: {exc}") from exc
    if not isinstance(doc, list):
        raise CoreError("trusttunnel /clients did not return a JSON array")
    counters: dict[str, tuple[int, int]] = {}
    sessions: dict[str, int] = {}
    for row in doc:
        if not isinstance(row, dict):
            continue
        name = str(row.get("username") or "")
        if not name:
            continue
        up = int(row.get("outbound") or 0)
        down = int(row.get("inbound") or 0)
        prev_up, prev_down = counters.get(name, (0, 0))
        counters[name] = (prev_up + up, prev_down + down)
        sessions[name] = sessions.get(name, 0) + int(row.get("sessions") or 0)
    return counters, sessions


# --------------------------------------------------------------------- #
# tt:// deep link (endpoint's own export format): base64url (unpadded)
# QUIC-varint TLV stream — version tag 0x00 = format 2, hostname 0x01,
# address 0x02, username 0x05, password 0x06, cert DER 0x08, name 0x0C.
# --------------------------------------------------------------------- #
def _tt_varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return bytes([(value >> 8) | 0x40, value & 0xFF])
    if value < 0x40000000:
        return bytes([(value >> 24) | 0x80, (value >> 16) & 0xFF,
                      (value >> 8) & 0xFF, value & 0xFF])
    return bytes([(value >> 56) | 0xC0] + [(value >> s) & 0xFF
                                           for s in (48, 40, 32, 24, 16, 8, 0)])


def _tt_tlv(tag: int, value: bytes) -> bytes:
    return _tt_varint(tag) + _tt_varint(len(value)) + value


def build_trusttunnel_link(hostname: str, address: str, username: str,
                           password: str, cert_der: bytes,
                           name: str = "") -> str:
    buf = b""
    buf += _tt_tlv(0x00, _tt_varint(2))
    buf += _tt_tlv(0x01, hostname.encode())
    buf += _tt_tlv(0x05, username.encode())
    buf += _tt_tlv(0x06, password.encode())
    buf += _tt_tlv(0x02, address.encode())
    if cert_der:
        buf += _tt_tlv(0x08, cert_der)
    if name:
        buf += _tt_tlv(0x0C, name.encode())
    return "tt://?" + base64.urlsafe_b64encode(buf).rstrip(b"=").decode()


class LocalTrustTunnelBackend:
    """One ``trusttunnel_endpoint`` child process per inbound."""

    def __init__(self, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or
                            "/var/lib/zagros/cores/trusttunnel")
        self.binary = str(settings.get("executable_path") or
                          os.path.join(self.work_dir, "trusttunnel_endpoint"))
        self._procs: dict[str, ManagedProcess] = {}
        self._rendered: dict[str, dict[str, str]] = {}
        self._hashes: dict[str, str] = {}

    def _ensure_dir(self) -> None:
        os.makedirs(self.work_dir, mode=0o750, exist_ok=True)

    def inbound_dir(self, tag: str) -> str:
        return os.path.join(self.work_dir, inbound_slug(tag))

    # ------------------------------------------------------------------ #
    def accounts_on_disk(self) -> dict[str, dict[str, Any]]:
        try:
            data = json.loads(Path(self.work_dir, "accounts.json").read_text(
                encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_accounts(self, accounts: dict[str, dict[str, Any]]) -> None:
        self._ensure_dir()
        tmp = Path(self.work_dir, "accounts.json.tmp")
        tmp.write_text(json.dumps(accounts, indent=1, sort_keys=True),
                       encoding="utf-8")
        tmp.replace(Path(self.work_dir, "accounts.json"))

    # ------------------------------------------------------------------ #
    def ensure_cert(self, tag: str, hostname: str) -> bytes:
        """Persisted self-signed cert+key for one inbound; regenerated
        only when the hostname changes. Returns the cert DER bytes (the
        bytes tt:// links pin)."""
        directory = self.inbound_dir(tag)
        os.makedirs(directory, mode=0o750, exist_ok=True)
        cert_path = os.path.join(directory, "cert.pem")
        key_path = os.path.join(directory, "key.pem")
        host_path = os.path.join(directory, "hostname.txt")
        try:
            prev = Path(host_path).read_text(encoding="utf-8").strip()
        except OSError:
            prev = ""
        if prev == hostname and os.path.exists(cert_path) \
                and os.path.exists(key_path):
            return self.cert_der(tag)
        import shutil
        if shutil.which("openssl") is None:
            raise CoreError("openssl not found — cannot mint TrustTunnel cert")
        san = (f"DNS:{hostname},DNS:localhost,IP:127.0.0.1,IP:::1"
               if hostname != "localhost"
               else "DNS:localhost,IP:127.0.0.1,IP:::1")
        proc = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:P-256",
             "-keyout", key_path, "-out", cert_path,
             "-days", "3650", "-nodes", "-subj", f"/CN={hostname}",
             "-addext", f"subjectAltName={san}"],
            capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise CoreError(
                f"openssl TrustTunnel cert failed: {proc.stderr.strip()[:200]}")
        os.chmod(key_path, 0o600)
        Path(host_path).write_text(hostname + "\n", encoding="utf-8")
        return self.cert_der(tag)

    def cert_der(self, tag: str) -> bytes:
        try:
            from cryptography import x509 as _x509
            from cryptography.hazmat.primitives.serialization import Encoding
            cert = _x509.load_pem_x509_certificate(
                Path(self.inbound_dir(tag), "cert.pem").read_bytes())
            return cert.public_bytes(Encoding.DER)
        except ImportError:
            pass
        # fallback: openssl re-encode PEM → DER
        proc = subprocess.run(
            ["openssl", "x509", "-in",
             os.path.join(self.inbound_dir(tag), "cert.pem"),
             "-outform", "DER"], capture_output=True, timeout=30)
        if proc.returncode != 0:
            raise CoreError("cannot read TrustTunnel cert DER")
        return proc.stdout

    # ------------------------------------------------------------------ #
    def write_config(self, inbounds: list[dict[str, Any]],
                     accounts: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
        self._ensure_dir()
        rendered: dict[str, dict[str, str]] = {}
        for ib in inbounds:
            tag = str(ib.get("tag") or f"trusttunnel-{ib['port']}")
            files = render_trusttunnel_configs(
                ib, accounts, work_dir_for=self.inbound_dir,
                advertise_host=str(self.settings.get("advertise_host") or ""))
            # An empty credentials file is a legitimate rendered state
            # (every user suspended/removed): it must be WRITABLE so the
            # deprovisioning actually reaches the endpoint. The no-users
            # refusal belongs to start(), below — when it lived here,
            # suspending the last user failed the whole apply and the
            # running endpoint kept serving the stale credentials.
            check_trusttunnel_configs(files, require_users=False)
            self.ensure_cert(tag, resolve_hostname(
                ib, str(self.settings.get("advertise_host") or "")))
            directory = self.inbound_dir(tag)
            os.makedirs(directory, mode=0o750, exist_ok=True)
            for name, text in files.items():
                tmp = os.path.join(directory, name + ".tmp")
                Path(tmp).write_text(text, encoding="utf-8")
                os.replace(tmp, os.path.join(directory, name))
            rendered[tag] = files
            self._hashes[tag] = hashlib.sha256(
                "".join(files[k] for k in sorted(files)).encode()).hexdigest()
        self._rendered = rendered
        return rendered

    def install_binary(self, version: str | None = None) -> str:
        """Fetch the pinned endpoint release (checksum-verified)."""
        from app.cores.github_install import host_arch, install_from_github

        arch = host_arch()
        triple = _RUST_TRIPLE.get(arch)
        if triple is None:
            raise CoreError(f"no TrustTunnel release asset for arch {arch}")
        version = (version or self.settings.get("release_version")
                   or TT_VERSION)
        tag = version if version.startswith("v") else f"v{version}"
        asset = f"trusttunnel-{tag}-linux-{triple}.tar.gz"
        sha = TT_TARBALL_SHA256.get(arch) if tag == TT_TAG else None
        self._ensure_dir()
        return install_from_github(
            repo=TT_REPO, target_executable=self.binary,
            asset_match=lambda name: name == asset,
            member_match=lambda m: m.rsplit("/", 1)[-1] == "trusttunnel_endpoint",
            pinned=(tag, asset), sha256=sha)

    def version(self) -> str | None:
        if not os.path.exists(self.binary):
            return None
        try:
            out = subprocess.run([self.binary, "--version"], capture_output=True,
                                 text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        text = (out.stdout or out.stderr or "").strip()
        return text.splitlines()[0].strip() if text else None

    # ------------------------------------------------------------------ #
    def start(self) -> None:
        if not self._rendered:
            raise CoreError(
                "trusttunnel config is not rendered yet — save an inbound first")
        if not os.path.exists(self.binary):
            raise CoreError(
                "trusttunnel_endpoint binary is not installed — "
                "install the TrustTunnel core first")
        for tag in sorted(self._rendered):
            if tag in self._procs and self._procs[tag].is_running:
                continue
            check_trusttunnel_configs(self._rendered[tag])
            directory = self.inbound_dir(tag)
            proc = ManagedProcess(
                [self.binary, os.path.join(directory, "vpn.toml"),
                 os.path.join(directory, "hosts.toml")],
                cwd=directory)
            proc.start()
            self._procs[tag] = proc

    def stop(self) -> None:
        for proc in self._procs.values():
            proc.stop()
        self._procs.clear()

    def reload(self) -> None:
        """The endpoint has no hot apply — restart is the apply path."""
        was_running = self.is_running()
        self.stop()
        if was_running:
            try:
                self.start()
            except CoreError:
                # Every rendered inbound having zero users means the
                # applied state IS "endpoint stopped" (the last user was
                # suspended/removed): stay down rather than resurrecting
                # the stale credentials the old process was serving.
                if self._rendered and all(
                        "[[client]]" not in files.get("credentials.toml", "")
                        for files in self._rendered.values()):
                    return
                raise

    def is_running(self) -> bool:
        return any(p.is_running for p in self._procs.values())

    def logs(self, tail: int = 200) -> list[str]:
        lines: list[str] = []
        for tag in sorted(self._procs):
            lines.extend(self._procs[tag].logs(tail))
        return lines[-tail:]

    def fetch_clients(self, tag: str) -> tuple[dict[str, tuple[int, int]],
                                               dict[str, int]]:
        """(per-user cumulative counters, per-user session counts)."""
        url = f"http://127.0.0.1:{metrics_port_for(tag)}/clients"
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                text = resp.read().decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001 — caller degrades honestly
            raise CoreError(f"trusttunnel /clients unreachable: {exc}") from exc
        return parse_trusttunnel_clients(text)
