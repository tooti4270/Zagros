"""Local apernet Hysteria2 runtime boundary (standalone core).

Upstream: github.com/apernet/hysteria (Aperture Internet Laboratory,
MIT). This is the OFFICIAL Hysteria2 daemon — a separate core from the
sing-box core's built-in ``hysteria2`` protocol, kept distinct in the
panel (core id ``hysteria2-apernet``) because its operational surface
is different in kind:

* **External HTTP auth** — users live in the panel, not in the daemon
  config. Each inbound's rendered config points ``auth.http.url`` at a
  loopback auth server owned by this backend; the daemon POSTs
  ``{addr, auth, tx}`` and the panel answers ``{ok, id}``. Creating,
  suspending or deleting a user therefore never restarts a daemon and
  never disturbs other users.
* **Traffic Stats API** — per-inbound loopback HTTP API
  (``GET /traffic`` cumulative ``{id: {tx, rx}}``, ``GET /online``,
  ``POST /kick``) guarded by a per-inbound secret. ``tx`` is bytes the
  server transmitted TO the client (panel downlink), ``rx`` bytes
  received FROM the client (panel uplink) — verified against the
  pinned binary with a controlled download (see CORES-LEDGER).
* **Native kick** — suspend = mark disabled in the account store
  (new auths refused) + ``POST /kick [account_id]`` on every inbound
  daemon; the live session dies immediately, everyone else keeps
  flowing. No process restart, unlike the sing-box core.

One daemon process per inbound, each in its own sub-directory of the
core work dir holding ``server.yaml`` + the TLS cert/key it serves.
Account state, per-inbound identity (obfs password, stats secret) and
the auth token live in ``state.json`` (0600) under the work dir; the
panel DB stays authoritative for ownership/grants.

Install: the pinned upstream release binary (raw asset, no archive),
verified against the SHA-256 recorded here (apernet app/v2.14.0
release assets, downloaded and hashed 2026-12-11) via
:func:`app.cores.github_install.install_from_github` — fail-closed:
a checksum mismatch or an unpinned version without a discoverable
release checksum never installs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from app.cores.exceptions import CoreError
from app.cores.process import ManagedProcess

HY2_VERSION = "2.14.0"
HY2_TAG = "app/v2.14.0"
HY2_REPO = "apernet/hysteria"
#: pinned raw-binary SHA-256 per host arch (release asset digests,
#: re-verified by download 2026-12-11)
HY2_BINARY_SHA256 = {
    "amd64": "fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2",
    "arm64": "e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab",
}
_SAFE_TAG = re.compile(r"[^A-Za-z0-9._-]+")


def inbound_slug(tag: str) -> str:
    return _SAFE_TAG.sub("-", str(tag or "hy2")).strip("-") or "hy2"


def yaml_quote(value: str) -> str:
    """Render a string as a YAML double-quoted scalar (escaped)."""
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
            out.append(f"\\x{ord(ch):02X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def listen_addr(listen: str, port: int) -> str:
    listen = str(listen or "0.0.0.0").strip()
    if listen in ("", "*"):
        listen = "0.0.0.0"
    if ":" in listen and not listen.startswith("["):
        listen = f"[{listen}]"  # bare IPv6 literal
    return f"{listen}:{int(port)}"


def render_server_config(
    inbound: dict[str, Any], identity: dict[str, Any], *,
    auth_url: str, cert_path: str, key_path: str, stats_port: int,
) -> str:
    """Render one inbound's apernet ``server.yaml``.

    Quality knobs only reach here (port / obfs / SNI-cert / bandwidth /
    masquerade); everything else is the upstream default, which is the
    quality-neutral choice the gaming preset relies on (no bandwidth
    caps unless the operator set them).
    """
    lines = [
        f"listen: {yaml_quote(listen_addr(str(inbound.get('listen') or '0.0.0.0'), int(inbound['port'])))}",
        "tls:",
        f"  cert: {yaml_quote(cert_path)}",
        f"  key: {yaml_quote(key_path)}",
        "auth:",
        "  type: http",
        "  http:",
        f"    url: {yaml_quote(auth_url)}",
        "    insecure: false",
    ]
    if str(inbound.get("obfs_mode") or "salamander") == "salamander":
        lines += [
            "obfs:",
            "  type: salamander",
            "  salamander:",
            f"    password: {yaml_quote(str(identity.get('obfs_password') or ''))}",
        ]
    up = int(inbound.get("up_mbps") or 0)
    down = int(inbound.get("down_mbps") or 0)
    if up or down:
        # UI/link caps are client-perspective; apernet server
        # bandwidth.up is server upload = client download. Swap.
        lines.append("bandwidth:")
        if down:
            lines.append(f"  up: {yaml_quote(f'{down} mbps')}")
        if up:
            lines.append(f"  down: {yaml_quote(f'{up} mbps')}")
    masquerade = str(inbound.get("masquerade") or "").strip()
    if masquerade:
        lines += [
            "masquerade:",
            "  type: proxy",
            "  proxy:",
            f"    url: {yaml_quote(masquerade)}",
            "    rewriteHost: true",
        ]
    lines += [
        # Task G v1.5.4 exact gaming profile. QUIC receive windows =
        # upstream Hysteria defaults (Task F: invented small 2/4MB
        # initial windows stalled flow control on the lossy high-BDP
        # Iran path; upstream says do not change these).
        # PMTU discovery OFF (disablePathMTUDiscovery=true): on the
        # lossy Iran path PMTU probes blackhole and stall the QUIC
        # connection; fixed packet size is steadier in game.
        # maxIncomingStreams=1024 upstream default, congestion
        # bbr/standard explicit, udpIdleTimeout=180s so game UDP
        # sessions survive lobby pauses without remapping.
        "quic:",
        "  initStreamReceiveWindow: 8388608",
        "  maxStreamReceiveWindow: 8388608",
        "  initConnReceiveWindow: 20971520",
        "  maxConnReceiveWindow: 20971520",
        "  maxIdleTimeout: 30s",
        "  maxIncomingStreams: 1024",
        "  disablePathMTUDiscovery: true",
        "congestion:",
        "  type: bbr",
        "  bbrProfile: standard",
        "udpIdleTimeout: 180s",
        "trafficStats:",
        f"  listen: {yaml_quote(f'127.0.0.1:{int(stats_port)}')}",
        f"  secret: {yaml_quote(str(identity.get('stats_secret') or ''))}",
        "",
    ]
    return "\n".join(lines)


def auth_decision(
    state: dict[str, Any], tag: str, auth: str,
) -> tuple[bool, str]:
    """Panel-side answer to one daemon auth callback.

    ``auth`` is the client's password (unique per account, minted by
    the driver) — the same single-secret shape sing-box Hysteria2
    links carry, so every client app works unchanged. The account is
    accepted only when enabled AND granted this inbound (an empty
    grant list means the account was provisioned without tag scoping
    and may use every inbound of this core). Comparison is
    constant-time per candidate.
    """
    candidate = str(auth or "")
    if not candidate:
        return False, ""
    for account_id, entry in (state.get("accounts") or {}).items():
        password = str((entry or {}).get("password") or "")
        if not password:
            continue
        if not hmac.compare_digest(password, candidate):
            continue
        if not entry.get("enabled", True):
            return False, ""
        tags = entry.get("inbound_tags") or []
        if tags and tag not in tags:
            return False, ""
        return True, str(account_id)
    return False, ""


def parse_traffic(text: str) -> dict[str, tuple[int, int]]:
    """``GET /traffic`` → {account_id: (uplink, downlink)}.

    Upstream ``tx``/``rx`` are from the CLIENT's perspective (core
    copy.go: remote→client bytes log as rx, client→remote as tx):
    tx = client upload = panel uplink, rx = client download =
    panel downlink. Proven live 2026-12-10: an 8 MB download moved
    rx by 8,003,957 and tx by only 977.
    """
    try:
        doc = json.loads(text or "{}")
    except ValueError as exc:
        raise CoreError(f"unparsable hysteria2 /traffic JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise CoreError("hysteria2 /traffic did not return a JSON object")
    out: dict[str, tuple[int, int]] = {}
    for account_id, row in doc.items():
        if not isinstance(row, dict):
            continue
        out[str(account_id)] = (int(row.get("tx") or 0),
                                int(row.get("rx") or 0))
    return out


def parse_online(text: str) -> dict[str, int]:
    """``GET /online`` → {account_id: live connection count}."""
    try:
        doc = json.loads(text or "{}")
    except ValueError as exc:
        raise CoreError(f"unparsable hysteria2 /online JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise CoreError("hysteria2 /online did not return a JSON object")
    return {str(k): int(v or 0) for k, v in doc.items()}


def build_hy2_link(
    *, password: str, host: str, port: int, sni: str, mport: str = "",
    obfs_password: str = "", insecure: bool = False, remark: str = "",
    up_mbps: int = 0, down_mbps: int = 0,
) -> str:
    """``hy2://`` share link (the shape every client app imports)."""
    from urllib.parse import quote, urlencode

    params: dict[str, str] = {}
    if sni:
        params["sni"] = sni
    if obfs_password:
        params["obfs"] = "salamander"
        params["obfs-password"] = obfs_password
    if insecure:
        params["insecure"] = "1"
    if mport:
        # Port hopping range — only when the inbound configures it
        # (server-side redirect range); never invented here.
        params["mport"] = str(mport)
    # Task D mirror-known-good: NO caps by default = client BBR
    # (Sanaei+V2Box proven in game; forced Brutal was our defect).
    # Only an explicit operator cap is delivered, as given.
    if int(up_mbps or 0) > 0:
        params["upmbps"] = str(int(up_mbps))
    if int(down_mbps or 0) > 0:
        params["downmbps"] = str(int(down_mbps))
    qs = f"?{urlencode(params)}" if params else ""
    frag = f"#{quote(remark)}" if remark else ""
    dial = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"hy2://{quote(password, safe='')}@{dial}:{int(port)}{qs}{frag}"


class _AuthServer:
    """Loopback HTTP auth callback server owned by the backend.

    The daemon POSTs ``{addr, auth, tx}`` to
    ``/auth/<tag>?t=<token>``; the token (per-core, persisted in
    state, only ever in the rendered config on this host) keeps other
    local processes from probing the account store. Answers are the
    upstream contract: ``{"ok": bool, "id": account_id}``.
    """

    def __init__(self, backend: "LocalHysteria2Backend") -> None:
        self._backend = backend
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> int:
        if self._server is not None:
            return self.port
        backend = self._backend

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 — http.server hook
                parsed = urlparse(self.path)
                parts = [unquote(p) for p in parsed.path.split("/") if p]
                token = (parse_qs(parsed.query).get("t") or [""])[0]
                ok, account_id = False, ""
                if len(parts) == 2 and parts[0] == "auth" \
                        and backend.check_auth_token(token):
                    try:
                        length = int(self.headers.get("Content-Length") or 0)
                        doc = json.loads(
                            self.rfile.read(length).decode("utf-8", "replace"))
                    except (ValueError, OSError):
                        doc = {}
                    if isinstance(doc, dict):
                        ok, account_id = backend.decide_auth(
                            parts[1], str(doc.get("auth") or ""),
                            str(doc.get("addr") or ""))
                body = json.dumps({"ok": ok, "id": account_id}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        class _Server(ThreadingHTTPServer):
            # default request_queue_size=5 drops auth callbacks under
            # a reconnect burst; 128 is loopback-only and reversible.
            request_queue_size = 128
            daemon_threads = True

        self._server = _Server(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True,
            name="hy2-apernet-auth")
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self.port = 0


class LocalHysteria2Backend:
    """One apernet ``hysteria server`` child process per inbound."""

    def __init__(self, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or
                            "/var/lib/zagros/cores/hysteria2-apernet")
        self.binary = str(settings.get("executable_path") or
                          os.path.join(self.work_dir, "hysteria"))
        self._procs: dict[str, ManagedProcess] = {}
        self._hashes: dict[str, str] = {}
        self._stats_ports: dict[str, int] = {}
        self._auth = _AuthServer(self)
        self._last_auth_ip: dict[str, str] = {}
        self._state_cache: tuple[float, dict[str, Any]] | None = None

    # ------------------------------------------------------------------ #
    def _ensure_dir(self) -> None:
        os.makedirs(self.work_dir, mode=0o750, exist_ok=True)

    def inbound_dir(self, tag: str) -> str:
        return os.path.join(self.work_dir, inbound_slug(tag))

    # ------------------------------------------------------------------ #
    # state store (accounts + per-inbound identity + auth token)
    def state_on_disk(self) -> dict[str, Any]:
        try:
            data = json.loads(Path(self.work_dir, "state.json").read_text(
                encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_state(self, state: dict[str, Any]) -> None:
        self._ensure_dir()
        tmp = Path(self.work_dir, "state.json.tmp")
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True),
                       encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(Path(self.work_dir, "state.json"))
        self._state_cache = None

    def _state_fresh(self) -> dict[str, Any]:
        """State for auth decisions, re-read when the file changes."""
        path = Path(self.work_dir, "state.json")
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return {}
        if self._state_cache is None or self._state_cache[0] != mtime:
            self._state_cache = (mtime, self.state_on_disk())
        return self._state_cache[1]

    def check_auth_token(self, token: str) -> bool:
        expected = str(self._state_fresh().get("auth_token") or "")
        return bool(expected) and hmac.compare_digest(expected, token or "")

    def decide_auth(self, tag: str, auth: str,
                    addr: str) -> tuple[bool, str]:
        ok, account_id = auth_decision(self._state_fresh(), tag, auth)
        if ok and addr:
            ip = addr.rsplit(":", 1)[0].strip("[]")
            if ip:
                self._last_auth_ip[account_id] = ip
        return ok, account_id

    def last_auth_ip(self, account_id: str) -> str | None:
        return self._last_auth_ip.get(account_id)

    # ------------------------------------------------------------------ #
    def install_binary(self, version: str | None = None) -> str:
        """Fetch the pinned apernet release (checksum-verified)."""
        from app.cores.github_install import host_arch, install_from_github

        arch = host_arch()
        version = (version or self.settings.get("release_version")
                   or HY2_VERSION)
        bare = str(version).removeprefix("app/").lstrip("v")
        tag = f"app/v{bare}"
        asset = f"hysteria-linux-{arch}"
        sha = HY2_BINARY_SHA256.get(arch) if tag == HY2_TAG else None
        if sha is None and tag == HY2_TAG:
            raise CoreError(
                f"no pinned hysteria2-apernet binary for arch {arch}")
        self._ensure_dir()
        return install_from_github(
            repo=HY2_REPO, target_executable=self.binary,
            asset_match=lambda name: name == asset,
            pinned=(tag, asset), sha256=sha)

    def version(self) -> str | None:
        if not os.path.exists(self.binary):
            return None
        try:
            out = subprocess.run([self.binary, "version"],
                                 capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        for line in (out.stdout or "").splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip().lstrip("v") or None
        return None

    # ------------------------------------------------------------------ #
    def ensure_cert(self, tag: str, sni: str) -> tuple[str, str]:
        """Persisted self-signed cert+key for one inbound (SAN = SNI);
        regenerated only when the SNI changes."""
        directory = self.inbound_dir(tag)
        os.makedirs(directory, mode=0o750, exist_ok=True)
        cert_path = os.path.join(directory, "cert.pem")
        key_path = os.path.join(directory, "key.pem")
        sni_path = os.path.join(directory, "sni.txt")
        try:
            prev = Path(sni_path).read_text(encoding="utf-8").strip()
        except OSError:
            prev = ""
        if prev == sni and os.path.exists(cert_path) \
                and os.path.exists(key_path):
            return cert_path, key_path
        import shutil
        if shutil.which("openssl") is None:
            raise CoreError(
                "openssl not found — cannot mint hysteria2-apernet cert")
        proc = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:P-256",
             "-keyout", key_path, "-out", cert_path,
             "-days", "3650", "-nodes", "-subj", f"/CN={sni}",
             "-addext", f"subjectAltName=DNS:{sni}"],
            capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise CoreError(
                f"openssl hysteria2-apernet cert failed: "
                f"{proc.stderr.strip()[:200]}")
        os.chmod(key_path, 0o600)
        Path(sni_path).write_text(sni + "\n", encoding="utf-8")
        return cert_path, key_path

    # ------------------------------------------------------------------ #
    def _allocate_stats_port(self, tag: str) -> int:
        used = set(self._stats_ports.values())
        for _ in range(20):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = int(sock.getsockname()[1])
            if port not in used:
                self._stats_ports[tag] = port
                return port
        raise CoreError("cannot allocate a loopback stats port")

    def _render_one(self, inbound: dict[str, Any],
                    state: dict[str, Any]) -> tuple[str, str]:
        """(config text, config path) for one inbound; mints identity."""
        tag = str(inbound["tag"])
        identity = (state.setdefault("inbounds", {})
                    .setdefault(tag, {}))
        if not identity.get("stats_secret"):
            identity["stats_secret"] = secrets.token_urlsafe(24)
        if str(inbound.get("obfs_mode") or "salamander") == "salamander" \
                and not identity.get("obfs_password"):
            identity["obfs_password"] = secrets.token_urlsafe(18)
        if str(inbound.get("cert_mode") or "self-signed") == "custom":
            cert_path = str(inbound.get("certificate_path") or "")
            key_path = str(inbound.get("certificate_key_path") or "")
        else:
            cert_path, key_path = self.ensure_cert(
                tag, str(inbound.get("sni") or "www.bing.com"))
        stats_port = self._stats_ports.get(tag) \
            or self._allocate_stats_port(tag)
        from urllib.parse import quote
        auth_url = (
            f"http://127.0.0.1:{self._auth.port}/auth/{quote(tag, safe='')}"
            f"?t={quote(str(state.get('auth_token') or ''), safe='')}")
        text = render_server_config(
            inbound, identity, auth_url=auth_url, cert_path=cert_path,
            key_path=key_path, stats_port=stats_port)
        directory = self.inbound_dir(tag)
        os.makedirs(directory, mode=0o750, exist_ok=True)
        path = os.path.join(directory, "server.yaml")
        tmp = Path(path + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o600)  # carries obfs/stats/auth secrets
        tmp.replace(Path(path))
        return text, path

    def _start_one(self, tag: str, path: str) -> None:
        proc = ManagedProcess(
            [self.binary, "server", "-c", path,
             "--disable-update-check"],
            cwd=self.inbound_dir(tag))
        proc.start()
        self._procs[tag] = proc
        # readiness = the stats API answers (the QUIC listener binds in
        # the same startup); a daemon that exits first fails loudly
        import time
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if not proc.is_running:
                raise CoreError(
                    f"hysteria2-apernet inbound '{tag}' exited during "
                    "startup: " + " | ".join(proc.logs(5)))
            try:
                self._stats_request(tag, "GET", "/traffic")
                return
            except CoreError:
                time.sleep(0.1)
        raise CoreError(
            f"hysteria2-apernet inbound '{tag}' stats API did not "
            "answer within 10s: " + " | ".join(proc.logs(5)))

    def reconcile(self, inbounds: list[dict[str, Any]],
                  state: dict[str, Any]) -> dict[str, Any]:
        """Converge daemons with the inbound document.

        Only inbounds whose rendered config changed (or that are not
        running) restart — an edit to one inbound never drops the
        users of another. Removed inbounds stop. Returns the state
        (identity minted along the way) for the driver to persist.
        """
        if not os.path.exists(self.binary):
            raise CoreError(
                "hysteria binary is not installed — install the "
                "Hysteria2 (apernet) core first")
        self._ensure_dir()
        if not state.get("auth_token"):
            state["auth_token"] = secrets.token_urlsafe(24)
        wanted = {str(ib["tag"]): ib for ib in inbounds}
        for tag in list(self._procs):
            if tag not in wanted:
                self._procs.pop(tag).stop()
                self._hashes.pop(tag, None)
                self._stats_ports.pop(tag, None)
        if not wanted:
            self._auth.stop()
            return state
        self._auth.start()
        rendered = {tag: self._render_one(wanted[tag], state)
                    for tag in sorted(wanted)}
        # identity minted above (stats secret / obfs / auth token) must
        # be on disk before any daemon starts: the stats client and
        # the auth callback both read secrets from the state file
        self.save_state(state)
        for tag in sorted(wanted):
            text, path = rendered[tag]
            # A renewed panel cert (custom mode points at the panel
            # LE files) changes no config text; fold cert+key bytes
            # into the digest so the next reconcile restarts the
            # daemon onto the renewed certificate.
            cert_blob = b""
            ib = wanted[tag]
            if str(ib.get("cert_mode") or "") == "custom":
                for fp in (ib.get("certificate_path"),
                           ib.get("certificate_key_path")):
                    try:
                        cert_blob += Path(str(fp)).read_bytes()
                    except OSError:
                        pass
            digest = hashlib.sha256(
                text.encode() + cert_blob).hexdigest()
            proc = self._procs.get(tag)
            if proc is not None and proc.is_running \
                    and self._hashes.get(tag) == digest:
                continue
            if proc is not None:
                proc.stop()
            self._start_one(tag, path)
            self._hashes[tag] = digest
        return state

    def start(self, inbounds: list[dict[str, Any]],
              state: dict[str, Any]) -> dict[str, Any]:
        return self.reconcile(inbounds, state)

    def stop(self) -> None:
        for proc in self._procs.values():
            proc.stop()
        self._procs.clear()
        self._hashes.clear()
        self._auth.stop()

    def is_running(self) -> bool:
        return any(p.is_running for p in self._procs.values())

    def running_tags(self) -> list[str]:
        return sorted(t for t, p in self._procs.items() if p.is_running)

    def logs(self, tail: int = 200) -> list[str]:
        lines: list[str] = []
        for tag in sorted(self._procs):
            lines.extend(self._procs[tag].logs(tail))
        return lines[-tail:]

    # ------------------------------------------------------------------ #
    # Traffic Stats API (loopback, per-inbound secret)
    def _stats_request(self, tag: str, method: str, path: str,
                       body: Any | None = None) -> str:
        port = self._stats_ports.get(tag)
        if not port:
            raise CoreError(
                f"hysteria2-apernet inbound '{tag}' is not running")
        secret = str(((self._state_fresh().get("inbounds") or {})
                      .get(tag) or {}).get("stats_secret") or "")
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", data=data, method=method,
            headers={"Authorization": secret,
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.read().decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001 — caller degrades honestly
            raise CoreError(
                f"hysteria2-apernet stats {method} {path} "
                f"for '{tag}' failed: {exc}") from exc

    def fetch_traffic(self, tag: str) -> dict[str, tuple[int, int]]:
        return parse_traffic(self._stats_request(tag, "GET", "/traffic"))

    def fetch_online(self, tag: str) -> dict[str, int]:
        return parse_online(self._stats_request(tag, "GET", "/online"))

    def kick(self, tag: str, account_ids: list[str]) -> None:
        """Native live-session teardown for these accounts on one
        inbound; other users' sessions are untouched upstream."""
        if account_ids:
            self._stats_request(tag, "POST", "/kick", list(account_ids))
