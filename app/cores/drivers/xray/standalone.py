"""Standalone Xray backend for the native Zagros Node Agent.

Unlike :class:`LegacyXrayBackend`, this adapter has no imports from the panel's
legacy database, singleton config, node fan-out, or host table. It owns one
Xray process and one atomic JSON document rooted in the node's configured data
path. The regular panel deliberately keeps using its legacy bridge until that
migration is performed separately.
"""
from __future__ import annotations

import copy
import json
import os
import re
import signal
import socket
import subprocess
import threading
import time
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError
from app.cores.types import CoreMetrics
from app.cores.drivers.xray.backend import XrayUsageStat


def _inbound_path(row, stream):
    net = stream.get("network", "tcp")
    if row.get("protocol") == "masque":
        return (stream.get("masqueSettings") or {}).get("path") or ""
    for key in ("xhttpSettings", "splithttpSettings", "wsSettings",
                "httpupgradeSettings", "httpSettings"):
        val = (stream.get(key) or {}).get("path")
        if val:
            return val
    if net in ("grpc", "gun"):
        return (stream.get("grpcSettings") or {}).get("serviceName") or ""
    return ""


def _inbound_hosts(row, stream):
    for key in ("xhttpSettings", "splithttpSettings", "wsSettings",
                "httpupgradeSettings", "httpSettings"):
        cfg = stream.get(key) or {}
        host = cfg.get("host") or (cfg.get("headers") or {}).get("Host")
        if host:
            return host if isinstance(host, list) else [host]
    auth = (stream.get("grpcSettings") or {}).get("authority")
    return [auth] if auth else []


def _xhttp_extra(stream):
    cfg = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
    extra = {k: cfg[k] for k in (
        "scMaxEachPostBytes", "scMaxConcurrentPosts",
        "scMinPostsIntervalMs", "xPaddingBytes", "noGRPCHeader",
        "keepAlivePeriod", "xmux", "headers") if cfg.get(k) not in
        (None, "", {}, 0, False)}
    return extra or None

def _vless_client_encryption(row: Mapping[str, Any]) -> str | None:
    if row.get("protocol") != "vless":
        return None
    settings = row.get("settings") or {}
    decryption = str(settings.get("decryption") or "none")
    if decryption == "none":
        return None
    if settings.get("encryption"):
        return str(settings["encryption"])
    from app.xray.vlessenc import client_encryption_from_decryption

    return client_encryption_from_decryption(decryption) or ""


class StandaloneXrayBackend:
    def __init__(self, settings: dict[str, Any]):
        self._settings = settings
        self._executable = Path(str(settings["executable_path"]))
        self._assets = Path(str(settings["assets_path"]))
        self._config = Path(str(settings["config_path"]))
        self._runtime_config = self._config.with_suffix(".runtime.json")
        # f-routingfix-3: routing rules / managed outbounds deployed through
        # set_routing_rules/set_outbounds survive document replacements
        # (every inbound sync rewrites the whole document) via this sidecar.
        self._managed_state = self._config.with_suffix(".managed.json")
        # §3 M9: pidfile so a restarted agent can find (verify + sweep)
        # the Xray its previous life started instead of spawning a
        # second one that dies on bind while the orphan serves on.
        self._pidfile = self._config.with_suffix(".pid")
        self._process: subprocess.Popen[str] | None = None
        self._logs: deque[str] = deque(maxlen=2000)
        self._lock = threading.RLock()
        self._api_port = self._free_port()
        self._counters: dict[str, tuple[int, int]] = {}
        self._managed_outbound_tags: set[str] = set()

    def _load_managed(self) -> dict[str, Any]:
        try:
            document = json.loads(self._managed_state.read_text())
        except (OSError, ValueError):
            return {}
        if not isinstance(document, dict):
            return {}
        return {
            "rules": [r for r in (document.get("rules") or []) if isinstance(r, dict)],
            "outbounds": [o for o in (document.get("outbounds") or [])
                          if isinstance(o, dict)],
        }

    def _save_managed(self, *, rules: list[dict[str, Any]] | None = None,
                      outbounds: list[dict[str, Any]] | None = None) -> None:
        document = self._load_managed()
        if rules is not None:
            document["rules"] = list(rules)
        if outbounds is not None:
            document["outbounds"] = list(outbounds)
        try:
            self._managed_state.parent.mkdir(parents=True, exist_ok=True)
            part = self._managed_state.with_suffix(".managed.part")
            part.write_text(json.dumps(document, ensure_ascii=False, indent=1) + "\n")
            os.chmod(part, 0o600)
            os.replace(part, self._managed_state)
        except OSError as exc:  # noqa: BLE001 - degrade, never block deploy
            self._logs.append(f"managed-state persist failed: {exc}")

    @staticmethod
    def _free_port() -> int:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def executable_path(self) -> str:
        return str(self._executable)

    @staticmethod
    def _seed() -> dict[str, Any]:
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [],
            "outbounds": [
                {"protocol": "freedom", "tag": "DIRECT"},
                {"protocol": "blackhole", "tag": "BLOCK"},
            ],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": []},
        }

    def _read(self) -> dict[str, Any]:
        if not self._config.exists():
            return self._seed()
        try:
            value = json.loads(self._config.read_text())
        except (OSError, ValueError) as exc:
            raise CoreError(f"cannot read standalone xray config: {exc}") from exc
        if not isinstance(value, dict):
            raise CoreError("standalone xray config must be a JSON object")
        return value

    @staticmethod
    def _validate(document: dict[str, Any], *, require_inbound: bool = False) -> None:
        inbounds = document.get("inbounds")
        outbounds = document.get("outbounds")
        if not isinstance(inbounds, list) or (require_inbound and not inbounds):
            raise CoreError("standalone xray config requires a non-empty inbounds list")
        if not isinstance(outbounds, list) or not outbounds:
            raise CoreError("standalone xray config requires a non-empty outbounds list")
        for label, rows in (("inbound", inbounds), ("outbound", outbounds)):
            tags = [str(row.get("tag") or "") for row in rows if isinstance(row, dict)]
            if len(tags) != len(rows) or any(not tag or "," in tag for tag in tags):
                raise CoreError(f"every xray {label} needs a valid non-empty tag")
            if len(set(tags)) != len(tags):
                raise CoreError(f"xray {label} tags must be unique")

    def _write(self, document: dict[str, Any]) -> None:
        self._validate(document)
        self._config.parent.mkdir(parents=True, exist_ok=True)
        part = self._config.with_suffix(self._config.suffix + ".part")
        part.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
        os.chmod(part, 0o600)
        os.replace(part, self._config)

    def _runtime_document(self) -> dict[str, Any]:
        document = copy.deepcopy(self._read())
        self._validate(document, require_inbound=True)
        document["api"] = {
            "tag": "API",
            "services": ["HandlerService", "StatsService", "LoggerService"],
        }
        document.setdefault("stats", {})
        policy = document.setdefault("policy", {})
        levels = policy.setdefault("levels", {}).setdefault("0", {})
        levels.setdefault("bufferSize", 1024)
        levels.setdefault("connIdle", 300)
        levels.update({"statsUserUplink": True, "statsUserDownlink": True,
                       "statsUserOnline": True})
        api_inbound = {
            "listen": "127.0.0.1", "port": self._api_port,
            "protocol": "dokodemo-door", "tag": "API_INBOUND",
            "settings": {"address": "127.0.0.1"},
        }
        document["inbounds"] = [
            row for row in document["inbounds"]
            if row.get("tag") != "API_INBOUND"
        ]
        document["inbounds"].insert(0, api_inbound)
        routing = document.setdefault("routing", {})
        rules = [
            row for row in routing.setdefault("rules", [])
            if row.get("inboundTag") != ["API_INBOUND"]
        ]
        rules.insert(0, {"type": "field", "inboundTag": ["API_INBOUND"],
                         "outboundTag": "API"})
        routing["rules"] = rules
        return document

    def _write_runtime(self) -> None:
        self._runtime_config.parent.mkdir(parents=True, exist_ok=True)
        part = self._runtime_config.with_suffix(".part")
        part.write_text(json.dumps(self._runtime_document(), ensure_ascii=False) + "\n")
        os.chmod(part, 0o600)
        os.replace(part, self._runtime_config)

    def _capture(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None
        for line in process.stdout:
            self._logs.append(line.rstrip())

    # ------------------------------------------------------------------ #
    # §3 M9: orphan adoption/sweep via a verified pidfile
    # ------------------------------------------------------------------ #
    def _write_pidfile(self, pid: int) -> None:
        try:
            self._pidfile.parent.mkdir(parents=True, exist_ok=True)
            part = self._pidfile.with_suffix(".pid.part")
            part.write_text(f"{pid}\n", encoding="ascii")
            os.replace(part, self._pidfile)
        except OSError as exc:  # noqa: BLE001 — degrade, never block start
            self._logs.append(f"pidfile persist failed: {exc}")

    def _remove_pidfile(self) -> None:
        try:
            self._pidfile.unlink()
        except OSError:
            pass

    def _read_pidfile(self) -> int | None:
        try:
            pid = int(self._pidfile.read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            return None
        return pid if pid > 0 else None

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            stat = Path(f"/proc/{pid}/stat").read_bytes()
        except OSError:
            return False
        fields = stat.rsplit(b")", 1)[-1].split()
        return not fields or fields[0] != b"Z"  # a zombie is dead

    def _verified_orphan_pid(self) -> int | None:
        """The pidfile's PID, but only when it is verifiably THIS
        backend's Xray from a previous life: live, not our own current
        child, and either its exe is the configured binary or its
        cmdline names both the binary and this backend's runtime
        config (script-hosted binaries show the interpreter as exe).
        A recycled PID belonging to someone else is ignored."""
        pid = self._read_pidfile()
        if pid is None or pid == os.getpid():
            return None
        if self._process is not None and self._process.pid == pid:
            return None
        if not self._pid_alive(pid):
            return None
        try:
            if os.path.realpath(os.readlink(f"/proc/{pid}/exe")) == \
                    os.path.realpath(self._executable):
                return pid
        except OSError:
            pass
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes() \
                .replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            return None
        if str(self._executable) in cmdline and \
                str(self._runtime_config) in cmdline:
            return pid
        return None

    def _sweep_orphan(self) -> None:
        pid = self._verified_orphan_pid()
        if pid is None:
            return
        self._logs.append(
            f"sweeping orphaned xray pid {pid} from a previous life")
        try:
            os.killpg(pid, signal.SIGTERM)  # it leads its own session
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                return
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self._pid_alive(pid):
            time.sleep(0.05)
        if self._pid_alive(pid):
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

    def start(self) -> None:
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                raise CoreError("standalone xray is already running")
            if not self._executable.is_file() or not os.access(self._executable, os.X_OK):
                raise CoreError(f"xray binary is not executable: {self._executable}")
            # §3 M9: a previous life's Xray still holding the inbound
            # ports must go before we spawn ours (it serves a stale
            # config and would make our bind fail).
            self._sweep_orphan()
            env = dict(os.environ)
            env["XRAY_LOCATION_ASSET"] = str(self._assets)
            for attempt in range(3):
                self._write_runtime()
                self._process = subprocess.Popen(
                    [str(self._executable), "run", "-config", str(self._runtime_config)],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                    env=env, start_new_session=True,
                )
                threading.Thread(target=self._capture, args=(self._process,),
                                 daemon=True).start()
                deadline = time.monotonic() + 3
                exited = False
                while time.monotonic() < deadline:
                    if self._process.poll() is not None:
                        exited = True
                        break
                    time.sleep(0.05)
                if not exited and self._process.poll() is None:
                    self._write_pidfile(self._process.pid)
                    return
                tail = "\n".join(self.logs(20))
                self._process = None
                # §3 M9: the API port was picked by bind-close-reuse
                # (TOCTOU) — if someone grabbed it first, re-roll and
                # retry instead of reporting the core dead.
                if attempt < 2 and ("bind" in tail or "already in use" in tail):
                    self._logs.append(
                        f"port {self._api_port} unavailable at start; "
                        "retrying with a fresh API port")
                    self._api_port = self._free_port()
                    continue
                raise CoreError(f"standalone xray exited during start: {tail[-2000:]}")
            raise CoreError("standalone xray did not remain running")

    def stop(self) -> None:
        with self._lock:
            process = self._process
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            self._process = None
            # §3 M9: stopping must also retire a previous life's orphan
            # (e.g. this backend never started one itself), and the
            # pidfile must not outlive the process it names.
            self._sweep_orphan()
            self._remove_pidfile()

    def restart(self) -> None:
        self.stop()
        self.start()

    def is_running(self) -> bool:
        if self._process is not None and self._process.poll() is None:
            return True
        # §3 M9: a verified orphan from a previous life IS this core
        # running (with a stale config) — report it honestly instead
        # of "down" while traffic flows through it.
        return self._verified_orphan_pid() is not None

    def version(self) -> str | None:
        if not self._executable.is_file():
            return None
        try:
            proc = subprocess.run([str(self._executable), "version"],
                                  capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        match = re.search(r"^Xray\s+([^\s]+)",
                          (proc.stdout or "") + (proc.stderr or ""), re.MULTILINE)
        return match.group(1) if match else None

    def metrics(self) -> CoreMetrics:
        metrics = CoreMetrics()
        if not self.is_running() or self._process is None:
            return metrics
        try:
            import psutil
            process = psutil.Process(self._process.pid)
            metrics.cpu_percent = process.cpu_percent(interval=None)
            metrics.memory_bytes = process.memory_info().rss
        except Exception:  # noqa: BLE001 - telemetry is best effort
            pass
        return metrics

    def logs(self, tail: int = 200) -> Sequence[str]:
        return list(self._logs)[-max(1, tail):]

    def inbounds(self) -> Mapping[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for row in self._read().get("inbounds", []):
            stream = row.get("streamSettings") or {}
            _tls = stream.get("tlsSettings") or {}
            _alpn = _tls.get("alpn") or []
            _sni = _tls.get("serverName")
            result[str(row["tag"])] = {
                "tag": row["tag"], "protocol": row.get("protocol"),
                "port": row.get("port"), "network": stream.get("network", "tcp"),
                "tls": stream.get("security", "none"),
                "sni": [_sni] if _sni else [],
                "path": _inbound_path(row, stream),
                "host": _inbound_hosts(row, stream),
                "mode": ((stream.get("xhttpSettings") or {}).get("mode")
                         or "") if stream.get("network") in
                        ("xhttp", "splithttp") else "",
                "extra": _xhttp_extra(stream),
                "masque_address": ((row.get("settings") or {}).get("address")
                                   if row.get("protocol") == "masque"
                                   else None),
                "masque_mtu": ((row.get("settings") or {}).get("mtu")
                               if row.get("protocol") == "masque"
                               else None),
                "header_type": "",
                # NaiveProxy's wire lives in the PROTOCOL settings (the
                # core forces its transport from there); delivery needs
                # it to pick naive+https vs naive+quic.
                "naive_network": (
                    (row.get("settings") or {}).get("network") or "tcp"
                    if row.get("protocol") == "naive" else None),
                # MASQUE wire = ALPN; path rides masqueSettings.
                "masque_mode": (
                    "both" if ("h3" in _alpn and "h2" in _alpn)
                    else "h2" if "h2" in _alpn else "h3"
                ) if row.get("protocol") == "masque" else None,
                # VLESS Encryption client string + XDRIVE settings —
                # node-side delivery needs exactly what the master
                # catalog derives (app/xray/config.py).
                "vless_encryption": _vless_client_encryption(row),
                "xdrive": (dict(stream.get("xdriveSettings") or {})
                           if stream.get("network") == "xdrive" else None),
            }
        return result

    def host_options(self, tag: str) -> Sequence[dict[str, Any]]:
        return []

    def _mutate(self, operation) -> None:
        with self._lock:
            document = self._read()
            operation(document)
            self._write(document)
            if self.is_running():
                self.restart()

    def apply_config_document(self, document: dict[str, Any]) -> None:
        with self._lock:
            candidate = copy.deepcopy(document)
            self._validate(candidate, require_inbound=True)
            # f-routingfix-3: a fresh inbound document never carries the
            # routing plane. Re-apply the persisted managed outbounds + rules
            # on top, so the next sync cannot silently wipe routing. A
            # managed outbound REPLACES a same-tag candidate entry: the
            # master's document may carry its own (decorated, master-local)
            # copy of that tag — the node's policy-plane version must win.
            managed = self._load_managed()
            managed_outbounds = managed.get("outbounds") or []
            managed_rules = managed.get("rules") or []
            if managed_outbounds:
                managed_tags = {str(row.get("tag") or "")
                                for row in managed_outbounds}
                kept = [row for row in candidate.get("outbounds", [])
                        if str(row.get("tag") or "") not in managed_tags]
                candidate["outbounds"] = kept + copy.deepcopy(managed_outbounds)
            if managed_rules:
                routing = candidate.setdefault("routing", {})
                routing["rules"] = copy.deepcopy(managed_rules)
                routing.setdefault("domainStrategy", "IPIfNonMatch")
            self._validate(candidate, require_inbound=True)
            self._write(candidate)
            if self.is_running():
                self.restart()

    def add_user(self, tag: str, protocol: str, email: str,
                 settings: dict[str, Any]) -> None:
        def add(document: dict[str, Any]) -> None:
            inbound = next((row for row in document["inbounds"]
                            if row.get("tag") == tag), None)
            if inbound is None or inbound.get("protocol") != protocol:
                raise CoreError(f"xray inbound '{tag}' does not serve {protocol}")
            clients = inbound.setdefault("settings", {}).setdefault("clients", [])
            clients[:] = [row for row in clients if row.get("email") != email]
            if protocol == "masque":
                # JSON users are {email, pass}, not {email, password}.
                clients.append({"email": email,
                                "pass": settings.get("password", "")})
            elif protocol == "hysteria":
                # JSON users are {email, auth}, not {email, password}.
                clients.append({"email": email,
                                "auth": settings.get("password", "")})
            else:
                clients.append({**settings, "email": email})
        self._mutate(add)

    def remove_user(self, tag: str, email: str) -> None:
        def remove(document: dict[str, Any]) -> None:
            inbound = next((row for row in document["inbounds"]
                            if row.get("tag") == tag), None)
            if inbound is None:
                return
            clients = inbound.setdefault("settings", {}).setdefault("clients", [])
            clients[:] = [row for row in clients if row.get("email") != email]
        self._mutate(remove)

    def _stats(self, reset: bool) -> dict[str, tuple[int, int]]:
        if not self.is_running():
            return {}
        try:
            from xray_api import XRay
            rows = XRay("127.0.0.1", self._api_port).get_users_stats(
                reset=reset, timeout=10)
        except Exception:  # noqa: BLE001 - a failed read must not invent traffic
            return {}
        totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for row in rows:
            if row.link not in {"uplink", "downlink"}:
                continue
            totals[row.name][0 if row.link == "uplink" else 1] += int(row.value)
        return {name: (value[0], value[1]) for name, value in totals.items()}

    def usage(self, reset: bool = False) -> list[XrayUsageStat]:
        return [XrayUsageStat(email=name, uplink=value[0], downlink=value[1])
                for name, value in self._stats(reset).items()]

    def online_device_details(self) -> dict[str, dict[str, int]]:
        if not self.is_running():
            return {}
        try:
            from xray_api import XRay
            return XRay("127.0.0.1", self._api_port).get_online_ip_details(timeout=10)
        except Exception:  # noqa: BLE001 — old Xray retains delta fallback
            return {}

    def online_devices(self) -> dict[str, set[str]]:
        detailed = self.online_device_details()
        return {email: set(ips) for email, ips in detailed.items()}

    def online_accounts(self) -> list[str]:
        native = self.online_devices()
        if native:
            return list(native)
        current = self._stats(False)
        online = [name for name, totals in current.items()
                  if name in self._counters and sum(totals) > sum(self._counters[name])]
        self._counters = current
        return online

    def set_routing_rules(self, rules: list[dict[str, Any]]) -> None:
        def update(document: dict[str, Any]) -> None:
            routing = document.setdefault("routing", {})
            routing["rules"] = copy.deepcopy(rules)
            routing.setdefault("domainStrategy", "IPIfNonMatch")
        self._mutate(update)
        self._save_managed(rules=copy.deepcopy(rules))

    def set_outbounds(self, outbounds: list[dict[str, Any]]) -> None:
        tags = [str(row.get("tag") or "") for row in outbounds]
        if any(not tag for tag in tags) or len(tags) != len(set(tags)):
            raise CoreError("xray outbound deployment contains invalid or duplicate tags")
        def update(document: dict[str, Any]) -> None:
            existing = [row for row in document.get("outbounds", [])
                        if row.get("tag") not in self._managed_outbound_tags
                        and not str(row.get("tag") or "").startswith("zg-")]
            document["outbounds"] = existing + copy.deepcopy(outbounds)
            self._managed_outbound_tags = set(tags)
        self._mutate(update)
        self._save_managed(outbounds=copy.deepcopy(outbounds))

    def ensure_listener(self, protocol: str, port: int) -> None:
        tag = f"zg-chain-{protocol}-{port}"
        def update(document: dict[str, Any]) -> None:
            if any(row.get("tag") == tag for row in document["inbounds"]):
                return
            settings = {"auth": "noauth", "udp": False} if protocol == "socks" else {}
            document["inbounds"].append({
                "listen": "127.0.0.1", "port": port,
                "protocol": protocol, "tag": tag, "settings": settings,
            })
        self._mutate(update)
