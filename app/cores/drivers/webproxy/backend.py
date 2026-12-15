"""Local GOST v3 runtime boundary (Web Proxy core).

Upstream: github.com/go-gost/gost, MIT. One ``gost`` daemon per host,
driven exclusively through its REST API on a unix socket (API-only mode,
no config file): the panel owns every object in it.

Topology (every property verified against the pinned gost 3.3.3 binary
with genuinely proxied client traffic, 2026-12-10):

* Per (account, inbound): ONE proxy **service** on the account's own
  allocated port — handler ``http`` / ``socks5`` / ``auto`` from the
  inbound's served-protocol list — guarded by a per-account **auther**
  (the account's proxy credentials; wrong or missing credentials are
  refused: HTTP 407, SOCKS5 handshake rejection) and carrying the
  account's **quota** objects on its listener. Per-user services keep
  every user's failure domain, credentials and counters separate.
* Per (account, inbound) there are THREE quota objects — direction
  ``in``, direction ``out`` and ``total`` — because the quota status
  reports a single ``used`` figure per object: the in/out pair gives
  the panel its uplink/downlink split, the total object (limit = the
  account's data limit when set) is the hard cap GOST itself enforces
  between panel recorder ticks.
* Every quota carries a **file store** at a stable path under the core
  work dir: the daemon restores ``used`` from it after a restart, so
  counters survive daemon/panel restarts. A quota update (PUT) with
  the same store path preserves the counter; changing the path would
  reset it — the paths here never change for a given quota name.
* SOCKS5 UDP-associate is not claimed by this driver (unverified
  against the pinned build); TCP proxying is what is sold.

Install: the pinned upstream release tarball, verified against the
SHA-256 recorded here (gost v3.3.3 release ``checksums.txt`` values,
re-verified by download 2026-12-10) via
:func:`app.cores.github_install.install_from_github`.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError
from app.cores.process import ManagedProcess

GOST_VERSION = "3.3.3"
GOST_TAG = "v3.3.3"
GOST_REPO = "go-gost/gost"
#: pinned tarball SHA-256 per host arch (upstream checksums.txt values)
GOST_TARBALL_SHA256 = {
    "amd64": "f4c1255dc892a7014c0ad6e5f1c3573108f7bea4403f04f21873406ab58aa666",
    "arm64": "4c704c92df6eeea8a3b08d0de4fd3c44343095a20136b3b6cf334f98d2f174ab",
}

_SAFE = re.compile(r"[^a-z0-9]+")

#: prefixes of every GOST object this core owns (apply() never touches
#: foreign objects; deletions are limited to these namespaces)
OWNED_PREFIXES = ("wp-", "wa-", "wqi-", "wqo-", "wqt-")


def slug(value: str, *, fallback: str = "x") -> str:
    """URL/name-safe slug for GOST object names."""
    text = _SAFE.sub("-", str(value or "").lower()).strip("-")
    return text or fallback


def account_slug(account_id: str) -> str:
    """Stable, bounded slug for one panel account id."""
    import hashlib

    text = slug(account_id, fallback="account")
    if len(text) <= 40:
        return text
    digest = hashlib.sha1(str(account_id).encode()).hexdigest()[:6]
    return f"{text[:33]}-{digest}"


def auther_name(tag: str, account_id: str) -> str:
    return (f"wa-{slug(tag, fallback='inbound')}"
            f"-{account_slug(account_id)}")


def user_service_name(tag: str, account_id: str) -> str:
    return f"wp-{slug(tag, fallback='inbound')}-{account_slug(account_id)}"


def quota_name(kind: str, tag: str, account_id: str) -> str:
    """kind ∈ {i, o, t} — the in / out / total quota of one account."""
    return f"wq{kind}-{slug(tag, fallback='inbound')}-{account_slug(account_id)}"


def handler_type(protocols: list[str]) -> str:
    """GOST proxy handler for an inbound's served-protocol list."""
    protos = {str(p).lower() for p in protocols or []}
    if protos == {"http"}:
        return "http"
    if protos == {"socks5"}:
        return "socks5"
    return "auto"


def service_addr(listen: str, port: int) -> str:
    listen = str(listen or "").strip()
    if listen in ("", "0.0.0.0", "::", "*"):
        return f":{int(port)}"
    return f"{listen}:{int(port)}"


def build_desired(inbounds: list[dict[str, Any]], state: dict[str, Any],
                  work_dir: str) -> dict[str, dict[str, dict[str, Any]]]:
    """Render the full desired GOST object set from panel state.

    Pure function of (inbounds, account state) — the real backend diffs
    it against the daemon's live objects, the test fake materialises it
    directly. ``state`` is the driver's persisted account store.
    """
    authers: dict[str, dict[str, Any]] = {}
    quotas: dict[str, dict[str, Any]] = {}
    services: dict[str, dict[str, Any]] = {}
    by_tag = {str(ib.get("tag") or ""): ib for ib in inbounds}
    accounts = state.get("accounts") or {}

    for account_id in sorted(accounts):
        entry = accounts[account_id]
        limit = entry.get("data_limit_bytes")
        for tag, alloc in sorted((entry.get("tags") or {}).items()):
            ib = by_tag.get(tag)
            if ib is None:
                continue
            for kind, direction in (("i", "in"), ("o", "out"), ("t", "total")):
                name = quota_name(kind, tag, account_id)
                quota: dict[str, Any] = {
                    "name": name,
                    "direction": direction,
                    "flush": "5s",
                    "store": {"type": "file",
                              "file": os.path.join(work_dir, "quotas",
                                                   f"{name}.json")},
                }
                if kind == "t" and limit:
                    # GOST's byte parser (alecthomas/units) rejects a bare
                    # number — it silently becomes limit 0 = no cap. The
                    # explicit "B" suffix parses to the exact byte count
                    # (verified against the pinned binary).
                    quota["limit"] = f"{int(limit)}B"
                quotas[name] = quota
            if not entry.get("enabled"):
                continue
            port = int(alloc.get("port") or 0)
            if not port:
                continue
            authers[auther_name(tag, account_id)] = {
                "name": auther_name(tag, account_id),
                "auths": [{
                    "username": str(entry.get("proxy_username") or ""),
                    "password": str(entry.get("proxy_password") or ""),
                }],
            }
            name = user_service_name(tag, account_id)
            services[name] = {
                "name": name,
                "addr": service_addr(str(ib.get("listen") or "0.0.0.0"), port),
                "handler": {
                    "type": handler_type(ib.get("protocols") or []),
                    "auther": auther_name(tag, account_id),
                    # UDP associate for socks5/auto (DNS/games); harmless
                    # for the http handler. Verified vs gost 3.3.3.
                    "metadata": {"udp": True},
                },
                "listener": {"type": "tcp",
                             "metadata": {"backlog": 4096,
                                          "keepalive": True}},
                "quotas": [quota_name("i", tag, account_id),
                           quota_name("o", tag, account_id),
                           quota_name("t", tag, account_id)],
            }
    return {"authers": authers, "quotas": quotas, "services": services}


def _subset_match(current: Any, desired: Any) -> bool:
    """True when every key of ``desired`` deep-equals ``current``'s.

    GOST fills defaults into stored objects, so equality on the whole
    document would churn a PUT on every reconcile; the panel only owns
    the keys it renders.
    """
    if isinstance(desired, dict):
        if not isinstance(current, dict):
            return False
        return all(_subset_match(current.get(k), v) for k, v in desired.items())
    if isinstance(desired, list):
        if not isinstance(current, list) or len(current) != len(desired):
            return False
        return all(_subset_match(c, d) for c, d in zip(current, desired))
    return current == desired


class _UnixHTTPConnection(http.client.HTTPConnection):
    """http.client transport over a unix domain socket (stdlib only)."""

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:  # noqa: D102 — http.client hook
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class GostApi:
    """Minimal client for the GOST REST config API over its unix socket."""

    def __init__(self, socket_path: str) -> None:
        self.socket_path = socket_path

    def request(self, method: str, path: str,
                body: dict[str, Any] | None = None) -> Any:
        conn = _UnixHTTPConnection(self.socket_path, timeout=10.0)
        try:
            payload = json.dumps(body) if body is not None else None
            headers = {"Content-Type": "application/json"} if body else {}
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
        except OSError as exc:
            raise CoreError(f"gost API {method} {path} failed: {exc}") from exc
        finally:
            conn.close()
        try:
            doc = json.loads(raw) if raw.strip() else {}
        except ValueError as exc:
            raise CoreError(
                f"gost API {method} {path} returned non-JSON: {raw[:120]}"
            ) from exc
        if isinstance(doc, dict) and doc.get("code") not in (None, 0):
            raise CoreError(
                f"gost API {method} {path}: {doc.get('msg') or doc.get('code')}")
        return doc.get("data") if isinstance(doc, dict) else doc

    def list_objects(self, kind: str) -> dict[str, dict[str, Any]]:
        data = self.request("GET", f"/config/{kind}")
        out: dict[str, dict[str, Any]] = {}
        for item in (data or {}).get("list") or []:
            if isinstance(item, dict) and item.get("name"):
                out[str(item["name"])] = item
        return out

    def get_quota_used(self, name: str) -> int | None:
        data = self.request("GET", f"/config/quotas/{name}")
        if not isinstance(data, dict):
            return None
        status = data.get("status") or {}
        try:
            return int(status.get("used") or 0)
        except (TypeError, ValueError):
            return None


class LocalGostBackend:
    """One panel-managed ``gost`` daemon (API-only) under the work dir."""

    def __init__(self, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or
                            "/var/lib/zagros/cores/webproxy")
        self.binary = str(settings.get("executable_path") or
                          os.path.join(self.work_dir, "gost"))
        self._proc: ManagedProcess | None = None

    # ------------------------------------------------------------------ #
    def _ensure_dir(self) -> None:
        os.makedirs(self.work_dir, mode=0o750, exist_ok=True)
        os.makedirs(self.run_dir, mode=0o750, exist_ok=True)
        os.makedirs(os.path.join(self.work_dir, "quotas"),
                    mode=0o750, exist_ok=True)

    @property
    def run_dir(self) -> str:
        return os.path.join(self.work_dir, "run")

    @property
    def socket_path(self) -> str:
        return os.path.join(self.run_dir, "api.sock")

    @property
    def state_path(self) -> str:
        return os.path.join(self.work_dir, "state.json")

    def api(self) -> GostApi:
        return GostApi(self.socket_path)

    # ------------------------------------------------------------------ #
    # account/fold state store (the panel DB stays authoritative for
    # ownership; this is the daemon-facing provisioning state)
    def state_on_disk(self) -> dict[str, Any]:
        try:
            data = json.loads(Path(self.state_path).read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_state(self, state: dict[str, Any]) -> None:
        self._ensure_dir()
        tmp = Path(self.state_path + ".tmp")
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True),
                       encoding="utf-8")
        tmp.replace(Path(self.state_path))

    # ------------------------------------------------------------------ #
    def install_binary(self, version: str | None = None) -> str:
        """Fetch the pinned gost release (checksum-verified, fail closed)."""
        from app.cores.github_install import host_arch, install_from_github

        arch = host_arch()
        version = (version or self.settings.get("release_version")
                   or GOST_VERSION)
        tag = version if version.startswith("v") else f"v{version}"
        bare = tag.lstrip("v")
        asset = f"gost_{bare}_linux_{arch}.tar.gz"
        sha = GOST_TARBALL_SHA256.get(arch) if tag == GOST_TAG else None
        self._ensure_dir()
        return install_from_github(
            repo=GOST_REPO, target_executable=self.binary,
            asset_match=lambda name: name == asset,
            member_match=lambda m: m.rsplit("/", 1)[-1] == "gost",
            pinned=(tag, asset), sha256=sha)

    def version(self) -> str | None:
        if not os.path.exists(self.binary):
            return None
        try:
            out = subprocess.run([self.binary, "-V"], capture_output=True,
                                 text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        text = (out.stdout or out.stderr or "").strip()
        if not text:
            return None
        first = text.splitlines()[0].strip()
        return first.removeprefix("gost ").strip() or first

    # ------------------------------------------------------------------ #
    def start(self) -> None:
        if self.is_running():
            return
        if not os.path.exists(self.binary):
            raise CoreError(
                "gost binary is not installed — install the Web Proxy core first")
        self._ensure_dir()
        try:
            os.unlink(self.socket_path)
        except FileNotFoundError:
            pass
        proc = ManagedProcess(
            [self.binary, "-api", f"unix://{self.socket_path}"],
            cwd=self.run_dir)
        proc.start()
        self._proc = proc
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if not proc.is_running:
                raise CoreError(
                    "gost daemon exited during startup: "
                    + " | ".join(proc.logs(5)))
            try:
                self.api().request("GET", "/config/services")
                return
            except CoreError:
                time.sleep(0.1)
        raise CoreError("gost daemon did not answer its API within 10s")

    def stop(self) -> None:
        if self._proc is not None:
            self._proc.stop()
            self._proc = None

    def is_running(self) -> bool:
        return bool(self._proc and self._proc.is_running)

    def logs(self, tail: int = 200) -> list[str]:
        return self._proc.logs(tail) if self._proc is not None else []

    # ------------------------------------------------------------------ #
    def apply(self, inbounds: list[dict[str, Any]],
              state: dict[str, Any]) -> None:
        """Reconcile the daemon's objects with the desired render.

        No-op while the daemon is down (start() applies on boot).
        Deletions only ever touch this core's own object namespaces,
        and a deleted quota's store file is removed with it so a later
        re-provision of the same name starts from a clean counter.
        """
        if not self.is_running():
            return
        desired = build_desired(inbounds, state, self.work_dir)
        api = self.api()
        kinds = ("quotas", "authers", "services")
        current = {kind: api.list_objects(kind) for kind in kinds}
        for kind in kinds:
            for name, want in sorted(desired[kind].items()):
                cur = current[kind].get(name)
                if cur is None:
                    api.request("POST", f"/config/{kind}", want)
                elif not _subset_match(
                        {k: v for k, v in cur.items() if k != "status"}, want):
                    api.request("PUT", f"/config/{kind}/{name}", want)
        for kind in ("services", "authers", "quotas"):
            for name in sorted(current[kind]):
                if name in desired[kind]:
                    continue
                if not name.startswith(OWNED_PREFIXES):
                    continue
                api.request("DELETE", f"/config/{kind}/{name}")
                if kind == "quotas":
                    try:
                        os.unlink(os.path.join(
                            self.work_dir, "quotas", f"{name}.json"))
                    except FileNotFoundError:
                        pass

    def counters(self) -> dict[str, int]:
        """Live ``used`` per quota object name ({} while daemon is down)."""
        if not self.is_running():
            return {}
        api = self.api()
        out: dict[str, int] = {}
        for name in api.list_objects("quotas"):
            if not name.startswith(OWNED_PREFIXES):
                continue
            used = api.get_quota_used(name)
            if used is not None:
                out[name] = used
        return out
