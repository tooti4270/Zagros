"""Local Mieru (mita) runtime boundary.

Upstream: github.com/enfein/mieru, GPL-3.0. The SERVER binary is ``mita``
and the CLIENT is ``mieru`` (upstream's naming swap). Zagros runs one
``mita run`` process per inbound, each in its own sub-directory of the
core work dir (rendered ``config.json`` + UDS socket), because mita binds
exactly the ports of one config document.

Install: the pinned upstream release tarball, verified against the
SHA-256 recorded here (the same pin the reference build script used:
mieru v3.40.0, tarball hashes re-verified by download 2026-11-28) via
:func:`app.cores.github_install.install_from_github` — never an
unverifiable binary.

Accounting surface: ``mita get metrics`` over the inbound's UDS prints a
JSON document whose ``users`` map carries cumulative per-user
``DownloadBytes``/``UploadBytes`` counters. That is genuine per-user
accounting; there is no per-user live-session/IP surface (``mita get
connections`` lists remote addresses with NO account attribution), so
the driver claims no online/IP attribution for this core.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError
from app.cores.process import ManagedProcess

MITA_VERSION = "3.40.0"
MITA_TAG = "v3.40.0"
MITA_REPO = "enfein/mieru"
#: pinned tarball SHA-256 per host arch (upstream .sha256.txt values)
MITA_TARBALL_SHA256 = {
    "amd64": "635dc431d5847cbd9567ed525ea55cc924949785617c6a5396bdd694917342a7",
    "arm64": "98d349cc21ea4d4a79a31c25eabdd39af4a7f6f3cf9f7d7a0a3eebda9ab70d76",
}

_SAFE_TAG = re.compile(r"[^A-Za-z0-9._-]+")


def inbound_slug(tag: str) -> str:
    return _SAFE_TAG.sub("-", str(tag or "mieru")).strip("-") or "mieru"


def transport_protocols(transport: str | None) -> list[str]:
    """Stored transport spelling → mita portBinding protocol names."""
    t = str(transport or "tcp").strip().lower()
    if t == "udp":
        return ["UDP"]
    if t in ("tcp+udp", "udp+tcp", "both"):
        return ["TCP", "UDP"]
    return ["TCP"]


def render_mieru_config(inbound: dict[str, Any],
                        accounts: list[dict[str, Any]]) -> str:
    """Render one inbound's mita server config JSON.

    ``accounts`` = [{'account_id','password'}] — only enabled accounts are
    passed in by the driver; accounts without a password cannot be
    authenticated by mita and are omitted. Hardening defaults are kept:
    allowPrivateIP/allowLoopbackIP are never set, so private/loopback
    targets stay refused.
    """
    port = int(inbound["port"])
    users = [{"name": str(a["account_id"]), "password": str(a["password"])}
             for a in accounts if a.get("password")]
    bindings = [{"port": port, "protocol": proto}
                for proto in transport_protocols(inbound.get("transport"))]
    cfg = {"portBindings": bindings, "users": users, "loggingLevel": "INFO"}
    return json.dumps(cfg, indent=1, sort_keys=False) + "\n"


def parse_mieru_metrics(text: str) -> dict[str, tuple[int, int]]:
    """Parse ``mita get metrics`` output → {account_id: (up, down)}.

    The command logs the metrics JSON through mita's logger, so the JSON
    document is located inside the output rather than assumed to be the
    whole of it. Counters are cumulative per user.
    """
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise CoreError("no metrics JSON in mita output")
    try:
        doc = json.loads(text[start:end + 1])
    except ValueError as exc:
        raise CoreError(f"unparsable mita metrics JSON: {exc}") from exc
    out: dict[str, tuple[int, int]] = {}
    for name, counters in (doc.get("users") or {}).items():
        if not isinstance(counters, dict):
            continue
        out[str(name)] = (int(counters.get("UploadBytes") or 0),
                          int(counters.get("DownloadBytes") or 0))
    return out


class LocalMieruBackend:
    """One ``mita`` child process per inbound, under the core work dir."""

    def __init__(self, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.work_dir = str(settings.get("work_dir") or
                            "/var/lib/zagros/cores/mieru")
        self.binary = str(settings.get("executable_path") or
                          os.path.join(self.work_dir, "mita"))
        self._procs: dict[str, ManagedProcess] = {}
        self._rendered: dict[str, str] = {}

    # ------------------------------------------------------------------ #
    def _ensure_dir(self) -> None:
        os.makedirs(self.work_dir, mode=0o750, exist_ok=True)

    def inbound_dir(self, tag: str) -> str:
        return os.path.join(self.work_dir, inbound_slug(tag))

    def config_path(self, tag: str) -> str:
        return os.path.join(self.inbound_dir(tag), "config.json")

    def sock_path(self, tag: str) -> str:
        return os.path.join(self.inbound_dir(tag), "mita.sock")

    # ------------------------------------------------------------------ #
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
        tmp.replace(Path(self.work_dir, "accounts.json"))

    # ------------------------------------------------------------------ #
    def write_config(self, inbounds: list[dict[str, Any]],
                     accounts: list[dict[str, Any]]) -> dict[str, str]:
        self._ensure_dir()
        rendered: dict[str, str] = {}
        for ib in inbounds:
            tag = str(ib.get("tag") or f"mieru-{ib['port']}")
            text = render_mieru_config(ib, accounts)
            os.makedirs(self.inbound_dir(tag), mode=0o750, exist_ok=True)
            tmp = self.config_path(tag) + ".tmp"
            Path(tmp).write_text(text, encoding="utf-8")
            os.replace(tmp, self.config_path(tag))
            rendered[tag] = text
        self._rendered = rendered
        return rendered

    def install_binary(self, version: str | None = None) -> str:
        """Fetch the pinned mita release (checksum-verified, fail closed)."""
        from app.cores.github_install import host_arch, install_from_github

        arch = host_arch()
        version = (version or self.settings.get("release_version")
                   or MITA_VERSION)
        tag = version if version.startswith("v") else f"v{version}"
        bare = tag.lstrip("v")
        asset = f"mita_{bare}_linux_{arch}.tar.gz"
        sha = MITA_TARBALL_SHA256.get(arch) if tag == MITA_TAG else None
        self._ensure_dir()
        return install_from_github(
            repo=MITA_REPO, target_executable=self.binary,
            asset_match=lambda name: name == asset,
            member_match=lambda m: m.rsplit("/", 1)[-1] == "mita",
            pinned=(tag, asset), sha256=sha)

    def version(self) -> str | None:
        if not os.path.exists(self.binary):
            return None
        try:
            out = subprocess.run([self.binary, "version"], capture_output=True,
                                 text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        text = (out.stdout or out.stderr or "").strip()
        return text.splitlines()[0].strip() if text else None

    # ------------------------------------------------------------------ #
    def start(self) -> None:
        if not self._rendered:
            raise CoreError("mieru config is not rendered yet — save an inbound first")
        if not os.path.exists(self.binary):
            raise CoreError(
                "mita binary is not installed — install the Mieru core first")
        for tag in sorted(self._rendered):
            if tag in self._procs and self._procs[tag].is_running:
                continue
            env = dict(os.environ)
            env["MITA_CONFIG_JSON_FILE"] = self.config_path(tag)
            env["MITA_UDS_PATH"] = self.sock_path(tag)
            env["MITA_INSECURE_UDS"] = "1"
            proc = ManagedProcess([self.binary, "run"],
                                  cwd=self.inbound_dir(tag), env=env)
            proc.start()
            self._procs[tag] = proc

    def stop(self) -> None:
        for proc in self._procs.values():
            proc.stop()
        self._procs.clear()

    def reload(self) -> None:
        """mita has no reliable hot apply — restart is the apply path."""
        was_running = self.is_running()
        self.stop()
        if was_running:
            self.start()

    def is_running(self) -> bool:
        return any(p.is_running for p in self._procs.values())

    def logs(self, tail: int = 200) -> list[str]:
        lines: list[str] = []
        for tag in sorted(self._procs):
            lines.extend(self._procs[tag].logs(tail))
        return lines[-tail:]

    def fetch_metrics(self, tag: str) -> dict[str, tuple[int, int]]:
        """Cumulative per-user counters of one inbound's daemon."""
        env = dict(os.environ)
        env["MITA_UDS_PATH"] = self.sock_path(tag)
        env["MITA_INSECURE_UDS"] = "1"
        try:
            out = subprocess.run([self.binary, "get", "metrics"], env=env,
                                 capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            raise CoreError(f"mita get metrics failed: {exc}") from exc
        if out.returncode != 0:
            raise CoreError(
                f"mita get metrics exited {out.returncode}: "
                f"{(out.stderr or '').strip()[:200]}")
        return parse_mieru_metrics(out.stdout or "")
