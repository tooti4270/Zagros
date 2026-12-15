"""help-batch2: outbound Test must PROVE authentication, not just dial.

A green test now means: a throwaway sing-box was started with exactly this
outbound, a real HTTP(S) request was sent THROUGH it (SOCKS5 ingress on
loopback), and the probe origin answered. Wrong password/UUID/key, a dead
upstream, or a blocked path all turn the test red — a bare TCP connect or
UDP route check never does.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

DEFAULT_PROBE_URL = "http://connectivitycheck.gstatic.com/generate_204"


class AuthProbeError(RuntimeError):
    pass


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def socks5_http_probe(socks_port: int, url: str = DEFAULT_PROBE_URL,
                      *, timeout: float = 12.0) -> float:
    """One real request through a loopback SOCKS5; returns elapsed ms.

    Raises AuthProbeError on any failure (auth refused upstream, tunnel
    dead, origin unreachable, non-2xx/3xx answer).
    """
    parsed = urlsplit(url or DEFAULT_PROBE_URL)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise AuthProbeError(f"invalid probe URL: {url!r}")
    host = parsed.hostname
    port = int(parsed.port or (443 if parsed.scheme == "https" else 80))
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    started = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", socks_port),
                                      timeout=timeout) as sock:
            sock.settimeout(timeout)
            # SOCKS5 greeting (no-auth on our own loopback ingress)
            sock.sendall(b"\x05\x01\x00")
            greeting = sock.recv(2)
            if greeting != b"\x05\x00":
                raise AuthProbeError("local SOCKS ingress refused greeting")
            host_bytes = host.encode("idna")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)])
                         + host_bytes + port.to_bytes(2, "big"))
            reply = sock.recv(4)
            if len(reply) < 2 or reply[1] != 0:
                code = reply[1] if len(reply) > 1 else -1
                raise AuthProbeError(
                    f"upstream refused the connection (SOCKS reply {code}) "
                    "— authentication or egress failed")
            atyp = reply[3] if len(reply) > 3 else 1
            if atyp == 1:
                sock.recv(4 + 2)
            elif atyp == 3:
                length = sock.recv(1)
                if length:
                    sock.recv(length[0] + 2)
            elif atyp == 4:
                sock.recv(16 + 2)
            stream: socket.socket | ssl.SSLSocket = sock
            if parsed.scheme == "https":
                stream = ssl.create_default_context().wrap_socket(
                    sock, server_hostname=host)
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                "User-Agent: zagros-outbound-test\r\nConnection: close\r\n\r\n"
            )
            stream.sendall(request.encode())
            head = b""
            while b"\r\n" not in head and len(head) < 4096:
                chunk = stream.recv(1024)
                if not chunk:
                    break
                head += chunk
    except AuthProbeError:
        raise
    except Exception as exc:  # noqa: BLE001 — failure IS the answer
        raise AuthProbeError(f"{type(exc).__name__}: {exc}") from exc
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    if not 200 <= status < 400:
        raise AuthProbeError(
            f"probe origin answered HTTP {status or '?'} through the "
            "outbound — authentication/egress not proven")
    return round((time.monotonic() - started) * 1000, 1)


def singbox_binary(runtime: Any) -> str | None:
    policy = getattr(runtime, "policy_router", None)
    getter = getattr(policy, "_singbox_binary", None)
    if callable(getter):
        try:
            candidate = getter()
            if candidate and os.path.isfile(candidate):
                return str(candidate)
        except Exception:  # noqa: BLE001 — fall through to PATH
            pass
    try:
        driver = runtime.core_manager.get("sing-box")
        backend = getattr(driver, "_backend", None)
        for candidate in (getattr(backend, "executable", None),
                          (getattr(driver, "settings", {}) or {}).get(
                              "executable_path")):
            if candidate and os.path.isfile(str(candidate)):
                return str(candidate)
    except Exception:  # noqa: BLE001
        pass
    return shutil.which("sing-box")


def _run_singbox_probe(binary: str, config: dict[str, Any],
                       socks_port: int, probe_url: str) -> float:
    with tempfile.TemporaryDirectory(prefix="zg-obtest-") as tmp:
        path = Path(tmp) / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        os.chmod(path, 0o600)
        check = subprocess.run([binary, "check", "-c", str(path)],
                               capture_output=True, text=True, timeout=20)
        if check.returncode != 0:
            detail = (check.stderr or check.stdout or "").strip()[-400:]
            raise AuthProbeError(f"sing-box rejected the outbound: {detail}")
        log = open(Path(tmp) / "run.log", "wb")  # noqa: SIM115
        proc = subprocess.Popen([binary, "run", "-c", str(path)],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise AuthProbeError(
                        "sing-box exited while starting the test outbound")
                try:
                    with socket.create_connection(
                            ("127.0.0.1", socks_port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.15)
            else:
                raise AuthProbeError("test SOCKS ingress did not listen")
            return socks5_http_probe(socks_port, probe_url)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()


def probe_native_outbound(binary: str, native: dict[str, Any], *,
                          tag: str, probe_url: str = "") -> float:
    """Prove auth+egress for one sing-box-native outbound dict."""
    url = (probe_url or "").strip() or DEFAULT_PROBE_URL
    socks_port = _free_port()
    base: dict[str, Any] = {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "mixed", "tag": "zg-test-in",
            "listen": "127.0.0.1", "listen_port": socks_port,
        }],
        "route": {"final": tag, "auto_detect_interface": True},
    }
    config = {**base, "outbounds": [native]}
    try:
        return _run_singbox_probe(binary, config, socks_port, url)
    except AuthProbeError as exc:
        # sing-box >= 1.11 moved WireGuard to endpoints; retry that shape
        # before declaring the outbound broken.
        if native.get("type") != "wireguard":
            raise
        endpoint = {k: v for k, v in native.items()}
        config = {**base, "endpoints": [endpoint],
                  "outbounds": [{"type": "direct", "tag": "zg-direct"}]}
        try:
            return _run_singbox_probe(binary, config, socks_port, url)
        except AuthProbeError:
            raise exc from None
