"""Local Telegram WEB-proxy runtime boundary (upstream telemt daemon).

Upstream: github.com/telemt/telemt, TELEMT Public License 3.3 (permissive:
use / reproduce / modify / distribute / sell with copyright + license
notices preserved). Telemt carries ordinary MTProxy streams through the
HTTPS/WebSocket WEB carrier that Telegram Desktop (and newer mobile
builds) speak as the ``WEB`` proxy type; it deliberately does NOT
terminate TLS.

Zagros therefore runs two child processes per core instance:

* **telemt** — WEB listener on loopback only (plain HTTP/1.1), one
  ``[[web.vhosts]]`` per inbound (hostname = the operator-configured
  domain), one profile per enabled account, Prometheus metrics and the
  authenticated control API on loopback.
* **HAProxy** — the public TLS terminator on TCP 443 (the WEB link
  carries no port; clients always dial 443). Certificates come from the
  panel cert store (``<data>/certs/<domain>/{fullchain,key}.pem`` — the
  layout the one-click domain+SSL / ACME renewal sweep maintains), so a
  renewed certificate is picked up by an mtime watch + seamless
  master-worker reload, never by hand.

Install: the pinned upstream release tarball (musl static build),
verified against the SHA-256 recorded here via
:func:`app.cores.github_install.install_from_github` — never an
unverifiable binary. The pins below are the publisher's own
``.sha256`` values for release 3.5.17, re-verified by download.

Suspend model (honest): removing a profile by config reload rejects NEW
bridges, but upstream does not terminate already-established WEB
sessions on profile removal — the control API's
``POST /v1/users/{u}/disable`` is the operation that "closes active
runtime sessions for that user". The driver therefore disables via the
API first (live cut), then re-renders without the account. Resume
re-renders and reloads.

Accounting surface: Prometheus ``telemt_user_octets_from_client_total`` /
``telemt_user_octets_to_client_total`` cumulative per-user counters
(WEB logical streams share the same per-user accounting as native
MTProxy) plus ``telemt_user_connections_current`` for online tracking.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError
from app.cores.process import ManagedProcess

TELEMT_VERSION = "3.5.17"
TELEMT_TAG = "3.5.17"  # upstream tags carry no leading "v"
TELEMT_REPO = "telemt/telemt"
#: pinned musl tarball SHA-256 per host arch (publisher .sha256 values,
#: re-verified by download 2026-12-12)
TELEMT_TARBALL_SHA256 = {
    "x86_64": "f1591635849e0aad31f147692b21726da2f49499aae3ece79f8760c92925133a",
    "aarch64": "c80b0159b41cf410b2a87cf62676d67a16a537bd7207602b60dd9ce56e14d1f6",
}

_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_CARRIERS = ("https", "https-lanes", "websocket", "websocket-lanes")

_DECOY_INDEX = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Welcome</title></head>
<body><h1>Welcome</h1><p>This site is under construction.</p></body></html>
"""


def _toml_str(value: str) -> str:
    """A TOML basic string. json.dumps escaping is a subset of TOML's for
    the values rendered here (no raw control characters survive it), and
    it keeps every rendered value an inert literal."""
    return json.dumps(str(value), ensure_ascii=False)


def render_telemt_config(*, inbounds: list[dict[str, Any]],
                         accounts: list[dict[str, Any]],
                         web_port: int, api_port: int, metrics_port: int,
                         api_token: str, decoy_dir: str) -> str:
    """Render telemt.toml. ``accounts`` = enabled accounts only:
    [{'account_id','secret','ad_tag'}]. Each inbound is one WEB vhost;
    every enabled account gets a profile on every vhost (the service
    layer decides who is provisioned on this core at all)."""
    if not accounts:
        # telemt rejects a vhost with zero profiles. When nobody is
        # provisioned/enabled, render one sink profile whose secret is
        # freshly random per render and never delivered to anyone —
        # the daemon stays valid and nobody can authenticate.
        accounts = [{"account_id": "__zagros_sink__",
                     "secret": secrets.token_hex(16), "ad_tag": ""}]
    use_middle = any(a.get("ad_tag") for a in accounts)
    lines = [
        "# Rendered by the Zagros panel — do not edit.",
        "[general]",
        f"use_middle_proxy = {'true' if use_middle else 'false'}",
        'log_level = "normal"',
        "",
        "[general.modes]",
        "classic = true",
        "secure = true",
        "tls = false",
        "",
        "[general.links]",
        "show = []",  # links carry secrets; never print them to logs
        "",
        "[server]",
        # No native listener is declared, so nothing binds this port;
        # telemt still requires the field. WEB is the only ingress.
        "port = 18443",
        f'metrics_listen = "127.0.0.1:{int(metrics_port)}"',
        'metrics_whitelist = ["127.0.0.1/32"]',
        "",
        "[server.api]",
        "enabled = true",
        f'listen = "127.0.0.1:{int(api_port)}"',
        'whitelist = ["127.0.0.1/32"]',
        f"auth_header = {_toml_str('Bearer ' + api_token)}",
        "read_only = false",
        "",
        "[[server.listeners]]",
        'ip = "127.0.0.1"',
        f"port = {int(web_port)}",
        'transport = "web"',
        "proxy_protocol = false",
        'web_client_ip_source = "x_forwarded_for"',
        'web_trusted_proxy_cidrs = ["127.0.0.1/32"]',
        "",
        "[censorship]",
        "mask = false",
        "tls_emulation = false",
        "",
        "[access.users]",
    ]
    for a in accounts:
        lines.append(f"{_toml_str(a['account_id'])} = "
                     f"{_toml_str(str(a['secret']).lower())}")
    tagged = [a for a in accounts if a.get("ad_tag")]
    if tagged:
        lines += ["", "[access.user_ad_tags]"]
        for a in tagged:
            lines.append(f"{_toml_str(a['account_id'])} = "
                         f"{_toml_str(str(a['ad_tag']).lower())}")
    # one carrier policy for the core: the first inbound's choice wins
    # (telemt's carrier is a [web]-level setting; per-vhost override is
    # possible upstream but the panel keeps one tidy knob per inbound
    # and applies the first — documented in the inbound form help).
    carrier = "https"
    for ib in inbounds:
        c = str(ib.get("carrier") or "").strip().lower()
        if c in _CARRIERS:
            carrier = c
            break
    lines += ["", "[web]", "enabled = true", f'carrier = "{carrier}"']
    for ib in inbounds:
        host = str(ib["hostname"]).strip().lower()
        public_ip = str(ib.get("public_ip") or "").strip()
        lines += [
            "",
            "[[web.vhosts]]",
            f"host = {_toml_str(host)}",
            f'public_addr = "{public_ip}:443"',
            "",
            "[web.vhosts.decoy]",
            'mode = "static_directory"',
            f"directory = {_toml_str(decoy_dir)}",
            'index = "index.html"',
        ]
        mode = str(ib.get("secret_mode") or "dd").strip().lower()
        if mode not in ("dd", "plain"):
            mode = "dd"
        for a in accounts:
            lines += [
                "",
                "[[web.vhosts.profiles]]",
                f"user = {_toml_str(a['account_id'])}",
                f'secret_mode = "{mode}"',
            ]
    return "\n".join(lines) + "\n"


def render_haproxy_config(*, cert_files: list[str], web_port: int,
                          listen: str = "0.0.0.0", port: int = 443) -> str:
    """HAProxy TLS terminator: public 443 -> telemt loopback WEB listener.

    Access logging stays OFF: request targets carry bridge capabilities
    and Authorization carries bearer tokens (upstream deployment
    invariant). X-Forwarded-For is overwritten with the single real
    client address telemt requires."""
    crt = " ".join(f"crt {p}" for p in cert_files)
    return (
        "# Rendered by the Zagros panel — do not edit.\n"
        "global\n"
        "    maxconn 8192\n"
        "    tune.bufsize 262144\n"
        "    tune.maxrewrite 8192\n"
        "defaults\n"
        "    mode http\n"
        "    timeout connect 5s\n"
        "    timeout client 120s\n"
        "    timeout server 120s\n"
        "    timeout tunnel 1h\n"
        "frontend tgweb_https\n"
        f"    bind {listen}:{int(port)} ssl {crt} alpn h2,http/1.1\n"
        "    http-request set-header X-Forwarded-For %[src]\n"
        "    default_backend tgweb_telemt\n"
        "backend tgweb_telemt\n"
        f"    server telemt 127.0.0.1:{int(web_port)}\n"
    )


class LocalTelemtBackend:
    """telemt + HAProxy child processes under the core work dir."""

    def __init__(self, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or
                            "/var/lib/zagros/cores/telegram-web")
        self.binary = str(settings.get("executable_path") or
                          os.path.join(self.work_dir, "telemt"))
        self.web_port = int(settings.get("web_port") or 18080)
        self.api_port = int(settings.get("api_port") or 23457)
        self.metrics_port = int(settings.get("metrics_port") or 23458)
        self.cert_store_dir = str(settings.get("cert_store_dir") or
                                  "/var/lib/zagros/certs")
        self.config_path = os.path.join(self.work_dir, "telemt.toml")
        self.haproxy_cfg = os.path.join(self.work_dir, "haproxy.cfg")
        self.decoy_dir = os.path.join(self.work_dir, "decoy")
        self._telemt: ManagedProcess | None = None
        self._haproxy: ManagedProcess | None = None
        self._cert_mtimes: dict[str, float] = {}
        self._rendered_inbounds: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ #
    def _ensure_dir(self) -> None:
        os.makedirs(self.work_dir, mode=0o750, exist_ok=True)
        os.makedirs(self.decoy_dir, mode=0o750, exist_ok=True)
        index = Path(self.decoy_dir, "index.html")
        if not index.exists():
            index.write_text(_DECOY_INDEX, encoding="utf-8")

    def api_token(self) -> str:
        self._ensure_dir()
        path = Path(self.work_dir, "api-token")
        try:
            token = path.read_text(encoding="utf-8").strip()
            if len(token) >= 24:
                return token
        except OSError:
            pass
        token = secrets.token_urlsafe(32)
        tmp = Path(self.work_dir, "api-token.tmp")
        tmp.write_text(token, encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        return token

    # account store (work_dir/accounts.json) — daemon-facing source the
    # config renderer uses; the panel DB stays authoritative for ownership.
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
        os.chmod(tmp, 0o600)
        tmp.replace(Path(self.work_dir, "accounts.json"))

    # ------------------------------------------------------------------ #
    # certificates: panel cert store layout <cert_store>/<name>/{fullchain,key}.pem
    def cert_paths(self, inbound: dict[str, Any]) -> tuple[str, str]:
        name = str(inbound.get("cert_name") or inbound.get("hostname")
                   or "").strip()
        base = Path(self.cert_store_dir, name)
        return str(base / "fullchain.pem"), str(base / "key.pem")

    def _combined_cert(self, inbound: dict[str, Any]) -> str:
        """HAProxy wants chain+key in one file; render it 0600 in the
        work dir and remember source mtimes for the renewal watch."""
        fullchain, key = self.cert_paths(inbound)
        host = str(inbound.get("hostname") or "").strip().lower()
        out_dir = Path(self.work_dir, "certs")
        out_dir.mkdir(mode=0o750, exist_ok=True)
        out = out_dir / f"{host}.pem"
        try:
            chain = Path(fullchain).read_bytes()
            key_bytes = Path(key).read_bytes()
            self._cert_mtimes[fullchain] = Path(fullchain).stat().st_mtime
            self._cert_mtimes[key] = Path(key).stat().st_mtime
        except OSError as exc:
            raise CoreError(
                f"Telegram WEB inbound '{inbound.get('tag')}' needs a "
                f"certificate for {host} in the panel cert store "
                f"({fullchain} + {key}) — issue one first "
                f"(Settings → Domain & SSL, or Certificates): {exc}"
            ) from exc
        tmp = out.with_suffix(".pem.tmp")
        tmp.write_bytes(chain.rstrip(b"\n") + b"\n" + key_bytes)
        os.chmod(tmp, 0o600)
        tmp.replace(out)
        return str(out)

    def certs_changed(self) -> bool:
        for path, mtime in list(self._cert_mtimes.items()):
            try:
                if Path(path).stat().st_mtime != mtime:
                    return True
            except OSError:
                return True
        return False

    # ------------------------------------------------------------------ #
    def write_config(self, inbounds: list[dict[str, Any]],
                     accounts: list[dict[str, Any]]) -> None:
        self._ensure_dir()
        self._rendered_inbounds = [dict(ib) for ib in inbounds]
        text = render_telemt_config(
            inbounds=inbounds, accounts=accounts, web_port=self.web_port,
            api_port=self.api_port, metrics_port=self.metrics_port,
            api_token=self.api_token(), decoy_dir=self.decoy_dir)
        tmp = self.config_path + ".tmp"
        Path(tmp).write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.config_path)
        cert_files = [self._combined_cert(ib) for ib in inbounds]
        haproxy_text = render_haproxy_config(
            cert_files=cert_files, web_port=self.web_port)
        tmp = self.haproxy_cfg + ".tmp"
        Path(tmp).write_text(haproxy_text, encoding="utf-8")
        os.replace(tmp, self.haproxy_cfg)

    def install_binary(self, version: str | None = None) -> str:
        """Fetch the pinned telemt release (checksum-verified, fail closed)."""
        from app.cores.github_install import host_arch, install_from_github

        arch = host_arch(rust=True)
        version = (version or self.settings.get("release_version")
                   or TELEMT_VERSION)
        tag = str(version).lstrip("v")
        asset = f"telemt-{arch}-linux-musl.tar.gz"
        sha = TELEMT_TARBALL_SHA256.get(arch) if tag == TELEMT_TAG else None
        self._ensure_dir()
        return install_from_github(
            repo=TELEMT_REPO, target_executable=self.binary,
            asset_match=lambda name: name == asset,
            member_match=lambda m: m.rsplit("/", 1)[-1] == "telemt",
            pinned=(tag, asset), sha256=sha)

    def version(self) -> str | None:
        if not os.path.exists(self.binary):
            return None
        try:
            out = subprocess.run([self.binary, "--version"],
                                 capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        text = (out.stdout or out.stderr or "").strip()
        # "telemt 3.5.17"
        return text.split()[-1] if text else None

    # ------------------------------------------------------------------ #
    def _haproxy_binary(self) -> str:
        found = shutil.which("haproxy")
        if not found:
            raise CoreError(
                "haproxy is not installed on this host — the Telegram WEB "
                "core needs it as the TLS terminator on port 443")
        return found

    def start(self) -> None:
        self._ensure_dir()
        if not Path(self.config_path).exists():
            raise CoreError(
                "telemt config is not rendered yet — save an inbound first")
        if not os.path.exists(self.binary):
            raise CoreError(
                "telemt binary is not installed — install the Telegram "
                "WEB core first")
        if self._telemt is None or not self._telemt.is_running:
            self._telemt = ManagedProcess(
                [self.binary, self.config_path], cwd=self.work_dir)
            self._telemt.start()
            self._wait_ready()
        if self._haproxy is None or not self._haproxy.is_running:
            # -W master-worker: SIGUSR2 reloads config+certs seamlessly;
            # -db keeps it in the foreground for ManagedProcess.
            self._haproxy = ManagedProcess(
                [self._haproxy_binary(), "-W", "-db", "-f", self.haproxy_cfg],
                cwd=self.work_dir)
            self._haproxy.start()
            time.sleep(0.5)
            if not self._haproxy.is_running:
                tail = "; ".join(self._haproxy.logs(20))
                raise CoreError(f"HAProxy (TLS terminator) exited: {tail}")

    def _wait_ready(self, timeout: float = 45.0) -> None:
        """telemt initialises its Telegram DC pool before binding the WEB
        listener (observed ~11 s); wait for the API, fail loud with logs."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._telemt is not None and not self._telemt.is_running:
                tail = "; ".join(self._telemt.logs(20))
                raise CoreError(f"telemt exited immediately: {tail}")
            try:
                with socket.create_connection(
                        ("127.0.0.1", self.web_port), timeout=2):
                    return
            except OSError:
                time.sleep(0.5)
        tail = "; ".join(self._telemt.logs(20)) if self._telemt else ""
        raise CoreError(f"telemt WEB listener did not come up: {tail}")

    def stop(self) -> None:
        for proc in (self._haproxy, self._telemt):
            if proc is not None:
                proc.stop()
        self._haproxy = None
        self._telemt = None
        self._sweep_orphans()

    def _sweep_orphans(self) -> None:
        """Kill telemt/haproxy children leaked by a crashed panel whose
        config path is ours (never another core's processes)."""
        import signal as _signal
        for pattern in (self.config_path, self.haproxy_cfg):
            try:
                out = subprocess.run(["pgrep", "-f", pattern],
                                     capture_output=True, text=True,
                                     timeout=10).stdout
            except Exception:  # noqa: BLE001 — stop must never raise
                continue
            for token in out.split():
                try:
                    pid = int(token)
                    if pid == os.getpid():
                        continue
                    os.kill(pid, _signal.SIGTERM)
                except (ValueError, OSError):
                    continue

    def is_running(self) -> bool:
        if self._telemt is not None and self._telemt.is_running:
            return True
        # adopted child from a previous panel boot
        try:
            out = subprocess.run(["pgrep", "-f", self.config_path],
                                 capture_output=True, text=True,
                                 timeout=10).stdout
            return bool(out.split())
        except Exception:  # noqa: BLE001 — status must never raise
            return False

    def reload(self) -> None:
        """Apply the rendered config: telemt generation reload via its
        control API (instant), HAProxy seamless reload via SIGUSR2.
        Falls back to a full restart when either side is not answering."""
        if not self.is_running():
            return
        try:
            resp = self._api("POST", "/v1/system/reload",
                             {"mode": "instant"})
            self._wait_reload(resp)
        except CoreError:
            self.stop()
            self.start()
            return
        if self._haproxy is not None and self._haproxy.is_running:
            import signal as _signal
            try:
                os.kill(self._haproxy.pid, _signal.SIGUSR2)
            except (OSError, TypeError):
                self._haproxy.stop()
                self._haproxy = None
                self.start()

    def maybe_reload_certs(self) -> None:
        """ACME renewal rewrites the cert store in place; when a source
        certificate changed under a running terminator, re-render the
        combined file and reload HAProxy so 443 serves the new cert."""
        if not self._rendered_inbounds or not self.certs_changed():
            return
        if self._haproxy is None or not self._haproxy.is_running:
            return
        for ib in self._rendered_inbounds:
            self._combined_cert(ib)
        import signal as _signal
        try:
            os.kill(self._haproxy.pid, _signal.SIGUSR2)
        except (OSError, TypeError):
            pass

    def logs(self, tail: int = 200) -> list[str]:
        lines: list[str] = []
        for proc in (self._telemt, self._haproxy):
            if proc is not None:
                lines.extend(proc.logs(tail))
        return lines[-tail:]

    # ------------------------------------------------------------------ #
    # control API (loopback, bearer token from the work dir)
    def _api(self, method: str, path: str,
             body: dict[str, Any] | None = None) -> Any:
        url = f"http://127.0.0.1:{self.api_port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.api_token()}",
            "Content-Type": "application/json",
        })
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
            raise CoreError(
                f"telemt API {method} {path} -> {exc.code}: {detail}"
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise CoreError(f"telemt API unreachable: {exc}") from exc

    def _wait_reload(self, resp: Any, timeout: float = 30.0) -> None:
        """Generation reload is asynchronous (~seconds); wait for its
        terminal state so callers (suspend/resume) return only once
        the new config is actually live."""
        reload_id = (resp or {}).get("data", {}).get("reload_id")
        if reload_id is None:
            return
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = self._api("GET", f"/v1/system/reload/{reload_id}")
            state = (status or {}).get("data", {}).get("state")
            if state == "succeeded":
                return
            if state == "failed":
                raise CoreError("telemt config reload failed")
            time.sleep(0.5)
        raise CoreError("telemt config reload timed out")

    def disable_user(self, account_id: str) -> None:
        """Live cut: closes the user's active WEB sessions immediately.
        The disabled override persists in the runtime across config
        reloads — only enable_user clears it (verified live)."""
        quoted = urllib.parse.quote(str(account_id), safe="")
        self._api("POST", f"/v1/users/{quoted}/disable")

    def enable_user(self, account_id: str) -> None:
        """Clear a previous API disable override (resume path)."""
        quoted = urllib.parse.quote(str(account_id), safe="")
        self._api("POST", f"/v1/users/{quoted}/enable")

    def fetch_metrics(self) -> str:
        url = f"http://127.0.0.1:{self.metrics_port}/metrics"
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001 — surfaced as CoreError
            raise CoreError(f"telemt metrics unreachable: {exc}") from exc
