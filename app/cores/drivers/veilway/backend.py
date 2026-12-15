"""Local Veilway node runtime boundary.

Upstream: github.com/veilway-project/veilway, Apache-2.0, alpha.
The node is one ``veilway run`` process per host serving every inbound
of this core from one JSON config document; the panel drives it
through its control API on a unix socket (``GET /v1/config`` for the
revision, ``PUT /v1/config`` with ``If-Match`` to apply, ``GET
/v1/users`` for per-user lifetime traffic counters, ``GET
/v1/sessions`` for live devices, ``GET /v1/inbounds`` for transport
public keys and TLS pins).

Install: the pinned upstream release binary (raw musl executable),
verified against the SHA-256 recorded here (GitHub release asset
digests for v0.3.23-alpha) via
:func:`app.cores.github_install.install_from_github` — fail closed,
never an unverifiable binary.

Transports (one panel inbound = one transport, the family pattern the
other cores use):

  * ``udp-obfs`` — direct UDP listener, keyed by each device's
    transport secret. This is the gaming transport.
  * ``tls`` — the node ends TLS itself (self-signed certificate it
    mints and renews, pin delivered in the profile); strangers are
    relayed to a decoy origin.
  * ``ws`` / ``fronted`` — upstream design: these sit BEHIND the
    operator's own web server, which ends TLS and hands the path to
    the node over loopback plain HTTP. The listener therefore binds
    loopback by default and the delivered profile points at the
    operator's public host; the web-server lines are the operator's
    to add (upstream config reference, "ws and fronted behind your
    web server"). Nothing here pretends otherwise.

Decoy origin: when the operator has not named their own site, the
driver serves a small static page on a loopback port of its own so
``tls``/``ws``/``fronted`` work out of the box; an operator with a
real site sets ``decoy_origin`` in the inbound's advanced fields and
that site is used instead (the upstream-recommended shape).

Padding is a real upstream knob, both sides: the node config carries
``padding: {wide, normal}`` upper bounds and the subscription profile
carries ``padding: {wide_max, normal_max, keepalive}``. Ranges are
upstream's: wide 512..1023, normal 64..255, keepalive bounds each
10..60 s with the upper at least 10 above the lower.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError
from app.cores.process import ManagedProcess

VEILWAY_VERSION = "0.3.23"
VEILWAY_TAG = "v0.3.23-alpha"
VEILWAY_REPO = "veilway-project/veilway"
#: pinned release-binary SHA-256 per host arch (GitHub asset digests)
VEILWAY_BINARY_SHA256 = {
    "amd64": "0b4d165810300032da6cc778c022cd4e058c8c3cad4bdf3c92b5c6bc146b7e81",
    "arm64": "6a0575c3cc321cfb6ab33077d803e616fe7a58fae16c12e12567a696133ad309",
}
_RUST_TRIPLE = {"amd64": "x86_64", "arm64": "aarch64"}

TRANSPORTS = ("udp-obfs", "ws", "tls", "fronted")
#: transports that need the node transport key + upgrade cookie + decoy
STREAM_TRANSPORTS = ("ws", "tls", "fronted")
#: wire protocol of each transport's listener (host-port claims)
TRANSPORT_WIRE = {"udp-obfs": "udp", "ws": "tcp", "tls": "tcp",
                  "fronted": "tcp"}

#: padding profiles: (wide, normal, keepalive_lo, keepalive_hi).
#: stealth = upstream defaults; gaming-minimal = the smallest padding
#: upstream allows on both sides plus the tightest keepalive range,
#: so game packets carry the least added size and an idle tunnel
#: proves liveness sooner. Padding only ever ADDS bytes inside the
#: envelope; the minimum is a quality choice, not a security one —
#: every transport stays "detectable" upstream either way.
PADDING_PROFILES: dict[str, tuple[int, int, int, int]] = {
    "stealth": (1023, 255, 20, 40),
    "gaming-minimal": (512, 64, 10, 20),
}

_SAFE_NAME = re.compile(r"[^a-z0-9._-]+")


def veilway_user_name(account_id: str) -> str:
    """Stable node user name for a panel account id.

    Node names match ``[a-z0-9][a-z0-9._-]{0,63}``; panel account ids
    (``7.alice``) mostly fit, but usernames may carry capitals or
    other characters. A short hash suffix keeps the mapping unique
    after sanitising, so two accounts can never collide into one
    node user (which would merge their counters).
    """
    base = _SAFE_NAME.sub("-", str(account_id).lower()).strip("-._")
    digest = hashlib.sha256(str(account_id).encode()).hexdigest()[:8]
    base = (base or "user")[:54].rstrip("-._") or "user"
    return f"{base}-{digest}"


def device_name(tag: str) -> str:
    """Node device name for one inbound of an account."""
    slug = _SAFE_NAME.sub("-", str(tag).lower()).strip("-._") or "inbound"
    return f"d-{slug}"[:64].rstrip("-._") or "d-inbound"


def b64_key(raw: bytes) -> str:
    """32 raw bytes as a config/profile key (standard base64, padded)."""
    return base64.b64encode(raw).decode()


def new_keypair() -> tuple[str, str]:
    """(private, public) X25519 keypair, base64 — WireGuard/transport."""
    from app.crypto.x25519 import generate_keypair

    private, public = generate_keypair()
    return b64_key(private), b64_key(public)


def public_of(private_b64: str) -> str:
    from app.crypto.x25519 import public_from_private

    return b64_key(public_from_private(base64.b64decode(private_b64)))


def new_secret() -> str:
    """A device transport secret: 32 random bytes, base64."""
    return b64_key(secrets.token_bytes(32))


def render_node_config(inbounds: list[dict[str, Any]],
                       accounts: list[dict[str, Any]],
                       decoy_origin: str) -> dict[str, Any]:
    """Render the node config document from driver state.

    ``inbounds`` are state entries (identity material already minted:
    ``private_key``, ``pool``, ``path``, ``upgrade_cookie``,
    ``transport_key`` for stream transports). ``accounts`` are state
    entries with per-inbound devices. Only accounts with at least one
    device on a live inbound become node users — a user with no
    devices is invalid upstream, and a suspended account stays in the
    document with ``enabled: false`` so the node cuts its live
    sessions itself (upstream: disabled = sessions dropped within a
    second) instead of the panel racing a removal.
    """
    dns_sets = []
    rendered_inbounds = []
    for ib in inbounds:
        tag = str(ib["tag"])
        proto = str(ib["protocol"])
        wide, normal, _lo, _hi = PADDING_PROFILES[
            str(ib.get("padding_profile") or "stealth")]
        entry: dict[str, Any] = {
            "tag": tag,
            "type": "veilway",
            "private_key": ib["private_key"],
            "address": [ib["pool"]],
            "mtu": int(ib.get("mtu") or 1390),
            "padding": {"wide": wide, "normal": normal},
        }
        listen = str(ib.get("listen") or "0.0.0.0")
        port = int(ib["port"])
        if proto == "udp-obfs":
            entry["transports"] = [{
                "type": "udp-obfs",
                "listen": f"{listen}:{port}",
                "limits": {"sessions": 16384},
            }]
        elif proto == "tls":
            entry["transport_keys"] = [ib["transport_key"]]
            entry["upgrade_cookie"] = ib["upgrade_cookie"]
            tls: dict[str, Any] = {"self_signed": True}
            if ib.get("tls_name"):
                tls["name"] = str(ib["tls_name"])
            entry["transports"] = [{
                "type": "tls",
                "listen": f"{listen}:{port}",
                "path": ib["path"],
                "tls": tls,
                "decoy": {"origin": str(ib.get("decoy_origin")
                                        or decoy_origin)},
            }]
        else:  # ws / fronted — behind the operator's web server
            entry["transport_keys"] = [ib["transport_key"]]
            if proto == "ws":
                entry["upgrade_cookie"] = ib["upgrade_cookie"]
            entry["transports"] = [{
                "type": proto,
                "listen": f"{listen}:{port}",
                "path": ib["path"],
                "decoy": {"origin": str(ib.get("decoy_origin")
                                        or decoy_origin)},
                "trusted_proxies": ["127.0.0.1"],
                "client_address_header": "X-Forwarded-For",
            }]
        rendered_inbounds.append(entry)
        dns = str(ib.get("dns") or "1.1.1.1")
        dns_sets.append({"tag": tag, "servers": [f"{dns}:53"],
                         "inbounds": [tag]})

    live_tags = {str(ib["tag"]) for ib in inbounds}
    users = []
    for account in accounts:
        devices = []
        for tag in sorted(account.get("devices") or {}):
            if tag not in live_tags:
                continue
            device = account["devices"][tag]
            devices.append({
                "name": device_name(tag),
                "public_key": device["public_key"],
                "transport_secrets": [device["transport_secret"]],
                "addresses": [device["address"]],
            })
        if not devices:
            continue
        users.append({
            "name": account["veilway_name"],
            "enabled": bool(account.get("enabled", True)),
            "devices": devices,
            "exits": ["main"],
            "exit": "main",
        })

    return {
        "version": 1,
        "log": {"level": "info"},
        "dns": {"servers": ["1.1.1.1:53"], "hijack": True,
                "sets": dns_sets},
        "inbounds": rendered_inbounds,
        "outbounds": [{"tag": "out-main", "type": "direct"}],
        "exits": [{
            "tag": "main",
            "name": "Direct",
            "backend": {"type": "netstack", "outbound": "out-main",
                        "udp_idle_secs": 120},
        }],
        "routing": {
            "default": "main",
            # peer isolation: tunnel users never reach each other
            "rules": [
                {"tag": "isolate-users", "ip": ["tunnel:users"],
                 "action": "reject"},
                {"tag": "no-private", "ip": ["geoip:private"],
                 "action": "reject"},
            ],
        },
        "users": users,
        "replay": {"cache": 262144,
                   "per_source": {"burst": 256, "rate": 32}},
    }


def parse_users_usage(payload: dict[str, Any]) -> dict[str, tuple[int, int]]:
    """``GET /v1/users`` → {node user name: (up_bytes, down_bytes)}.

    ``traffic`` holds lifetime counters (up = device into the node =
    panel uplink); they survive reloads and restarts via the node's
    state file, which is what makes the panel fold exactly-once.
    """
    out: dict[str, tuple[int, int]] = {}
    for user in payload.get("users") or []:
        if not isinstance(user, dict):
            continue
        traffic = user.get("traffic") or {}
        out[str(user.get("name") or "")] = (
            int(traffic.get("up_bytes") or 0),
            int(traffic.get("down_bytes") or 0))
    out.pop("", None)
    return out


def tune_socket_buffers(target: int = 16 * 1024 * 1024) -> dict[str, Any]:
    """Raise kernel socket-buffer ceilings for the gaming path.

    Best-effort and raise-only: a container with a read-only
    ``/proc/sys`` (the usual panel deployment) cannot change host
    sysctls, and that must never fail an install — the result is
    reported so the operator can apply it on the host. Values are
    never lowered.
    """
    result: dict[str, Any] = {}
    for key in ("rmem_max", "wmem_max", "rmem_default", "wmem_default"):
        path = f"/proc/sys/net/core/{key}"
        try:
            current = int(Path(path).read_text().strip())
        except (OSError, ValueError):
            result[key] = None
            continue
        result[key] = current
        if current >= target:
            continue
        try:
            Path(path).write_text(str(target))
            result[key] = int(Path(path).read_text().strip())
        except OSError:
            pass  # read-only /proc/sys — host property, reported as-is
    return result


class _DecoyHandler(http.server.BaseHTTPRequestHandler):
    """The built-in decoy site: one plain page, no panel fingerprints."""

    protocol_version = "HTTP/1.1"
    _BODY = (b"<!doctype html><html><head><title>Welcome</title></head>"
             b"<body><h1>Welcome</h1><p>This site is under "
             b"construction.</p></body></html>")

    def _serve(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 1 << 20))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(self._BODY)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(self._BODY)

    do_GET = _serve
    do_POST = _serve
    do_HEAD = _serve
    do_PUT = _serve
    do_DELETE = _serve

    def log_message(self, *_args: Any) -> None:  # never log visitors
        pass


class LocalVeilwayBackend:
    """One ``veilway run`` child process + its control-API socket."""

    def __init__(self, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or
                            "/var/lib/zagros/cores/veilway")
        self.binary = str(settings.get("executable_path") or
                          os.path.join(self.work_dir, "veilway"))
        self._proc: ManagedProcess | None = None
        self._decoy: http.server.ThreadingHTTPServer | None = None
        self._decoy_port: int | None = None

    # ------------------------------------------------------------------ #
    def _ensure_dir(self) -> None:
        os.makedirs(self.work_dir, mode=0o750, exist_ok=True)

    @property
    def config_path(self) -> str:
        return os.path.join(self.work_dir, "config.json")

    @property
    def state_path(self) -> str:
        return os.path.join(self.work_dir, "veilway-state.json")

    @property
    def api_sock(self) -> str:
        return os.path.join(self.work_dir, "veilway.sock")

    # ------------------------------------------------------------------ #
    # driver state store (work_dir/panel-state.json, 0600 — holds keys)
    def state_on_disk(self) -> dict[str, Any]:
        try:
            data = json.loads(Path(self.work_dir, "panel-state.json")
                              .read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_state(self, state: dict[str, Any]) -> None:
        self._ensure_dir()
        tmp = Path(self.work_dir, "panel-state.json.tmp")
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True),
                       encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(Path(self.work_dir, "panel-state.json"))

    # ------------------------------------------------------------------ #
    def install_binary(self, version: str | None = None) -> str:
        """Fetch the pinned node binary (checksum-verified, fail closed).

        Only the pinned release is installable: an arbitrary version
        has no recorded SHA-256 here, and an unverifiable binary is
        never installed. Socket-buffer tuning rides along (raise-only,
        best-effort — see :func:`tune_socket_buffers`).
        """
        from app.cores.github_install import host_arch, install_from_github

        arch = host_arch()
        wanted = str(version or self.settings.get("release_version")
                     or VEILWAY_VERSION)
        if wanted not in (VEILWAY_VERSION, VEILWAY_TAG):
            raise CoreError(
                f"Veilway {wanted} has no pinned SHA-256 in this panel; "
                f"only {VEILWAY_TAG} is installable")
        asset = f"veilway-{_RUST_TRIPLE[arch]}-unknown-linux-musl"
        self._ensure_dir()
        tag = install_from_github(
            repo=VEILWAY_REPO, target_executable=self.binary,
            asset_match=lambda name: name == asset,
            pinned=(VEILWAY_TAG, asset),
            sha256=VEILWAY_BINARY_SHA256[arch])
        tune_socket_buffers()
        return tag

    def version(self) -> str | None:
        if not os.path.exists(self.binary):
            return None
        try:
            out = subprocess.run([self.binary, "--version"],
                                 capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        text = (out.stdout or out.stderr or "").strip()
        # "veilway 0.3.23"
        return text.split()[-1] if text else None

    # ------------------------------------------------------------------ #
    # decoy origin (built-in static site on loopback)
    def decoy_origin(self) -> str:
        if self._decoy is None:
            server = http.server.ThreadingHTTPServer(
                ("127.0.0.1", 0), _DecoyHandler)
            server.daemon_threads = True
            self._decoy_port = int(server.server_address[1])
            threading.Thread(target=server.serve_forever,
                             daemon=True).start()
            self._decoy = server
        return f"http://127.0.0.1:{self._decoy_port}"

    def _stop_decoy(self) -> None:
        if self._decoy is not None:
            self._decoy.shutdown()
            self._decoy = None
            self._decoy_port = None

    # ------------------------------------------------------------------ #
    # control API (HTTP/1.1 JSON over the unix socket)
    def api(self, method: str, path: str,
            body: dict[str, Any] | None = None,
            headers: dict[str, str] | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("veilway", timeout=30)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(30)
        try:
            sock.connect(self.api_sock)
        except OSError as exc:
            raise CoreError(
                f"veilway control API unreachable: {exc}") from exc
        conn.sock = sock
        payload = None
        hdrs = dict(headers or {})
        if body is not None:
            payload = json.dumps(body)
            hdrs["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            raise CoreError(f"veilway control API failed: {exc}") from exc
        finally:
            conn.close()
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            data = {}
        return resp.status, data if isinstance(data, dict) else {}

    def _api_ok(self, method: str, path: str,
                body: dict[str, Any] | None = None,
                headers: dict[str, str] | None = None) -> dict:
        status, data = self.api(method, path, body, headers)
        if status != 200:
            error = (data.get("error") or {}) if isinstance(data, dict) \
                else {}
            details = "; ".join(
                f"{d.get('path')}: {d.get('message')}"
                for d in error.get("details") or []
                if isinstance(d, dict))
            raise CoreError(
                f"veilway {method} {path} refused ({status} "
                f"{error.get('code') or ''}): "
                f"{error.get('message') or 'no message'}"
                + (f" [{details}]" if details else ""))
        return data

    # ------------------------------------------------------------------ #
    # config apply: file is the boot source, API PUT is the live reload
    def write_config_file(self, config: dict[str, Any]) -> None:
        self._ensure_dir()
        tmp = Path(self.config_path + ".tmp")
        tmp.write_text(json.dumps(config, indent=1), encoding="utf-8")
        os.chmod(tmp, 0o600)  # node refuses group/other-readable configs
        tmp.replace(Path(self.config_path))

    def apply_config(self, config: dict[str, Any]) -> None:
        """Put a rendered config in force.

        Running node: ``PUT /v1/config`` with the current revision —
        the node validates, prepares listeners, swaps atomically and
        writes the file itself; a refusal leaves the running config
        untouched and surfaces here as an error. Stopped node: the
        file is written for the next start.
        """
        if not self.is_running():
            self.write_config_file(config)
            return
        current = self._api_ok("GET", "/v1/config")
        revision = str(current.get("revision") or "")
        status, data = self.api(
            "PUT", "/v1/config", config,
            headers={"If-Match": f'"{revision}"'})
        if status == 409:  # revision moved under us — re-read once
            current = self._api_ok("GET", "/v1/config")
            revision = str(current.get("revision") or "")
            status, data = self.api(
                "PUT", "/v1/config", config,
                headers={"If-Match": f'"{revision}"'})
        if status != 200:
            error = (data.get("error") or {}) if isinstance(data, dict) \
                else {}
            details = "; ".join(
                f"{d.get('path')}: {d.get('message')}"
                for d in error.get("details") or []
                if isinstance(d, dict))
            raise CoreError(
                f"veilway refused the config ({status} "
                f"{error.get('code') or ''}): "
                f"{error.get('message') or 'no message'}"
                + (f" [{details}]" if details else ""))

    # ------------------------------------------------------------------ #
    def start(self) -> None:
        if self.is_running():
            return
        if not os.path.exists(self.binary):
            raise CoreError(
                "veilway binary is not installed — install the "
                "Veilway core first")
        if not os.path.exists(self.config_path):
            raise CoreError(
                "veilway config is not rendered yet — save an "
                "inbound first")
        self._ensure_dir()
        proc = ManagedProcess(
            [self.binary, "run", "--config", self.config_path,
             "--state", self.state_path, "--api", self.api_sock],
            cwd=self.work_dir)
        proc.start()
        self._proc = proc
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if not proc.is_running:
                tail = "\n".join(proc.logs(20))
                self._proc = None
                raise CoreError(
                    f"veilway node exited at start:\n{tail}")
            try:
                status, _ = self.api("GET", "/v1/status")
                if status == 200:
                    return
            except CoreError:
                pass
            time.sleep(0.25)
        raise CoreError("veilway node did not answer its control API "
                        "within 15s")

    def stop(self) -> None:
        if self._proc is not None:
            self._proc.stop()
            self._proc = None
        self._stop_decoy()

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.is_running

    def logs(self, tail: int = 200) -> list[str]:
        return self._proc.logs(tail) if self._proc is not None else []

    # ------------------------------------------------------------------ #
    def users_usage(self) -> dict[str, tuple[int, int]]:
        return parse_users_usage(self._api_ok("GET", "/v1/users"))

    def sessions(self) -> list[dict[str, Any]]:
        data = self._api_ok("GET", "/v1/sessions")
        return [s for s in data.get("sessions") or []
                if isinstance(s, dict)]

    def inbound_info(self) -> dict[str, dict[str, Any]]:
        """Running inbounds by tag (transport public key, TLS pin)."""
        data = self._api_ok("GET", "/v1/inbounds")
        out: dict[str, dict[str, Any]] = {}
        for entry in data.get("inbounds") or []:
            if isinstance(entry, dict) and entry.get("tag"):
                out[str(entry["tag"])] = entry
        return out

    def tls_pin(self, tag: str) -> str | None:
        """The self-signed pin a tls profile must carry, if running."""
        info = self.inbound_info().get(tag) or {}
        for transport in info.get("transports") or []:
            if isinstance(transport, dict) \
                    and transport.get("transport") == "tls" \
                    and transport.get("pin"):
                return str(transport["pin"])
        return None
