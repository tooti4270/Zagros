"""NAIVE track: pinned self-built patched Xray — asset integrity, install,
and the version-trap guard.

The NAIVE track is Zagros' own build of XTLS/Xray-core v26.11.9 + the
fork's patch set (NaiveProxy server). These tests pin:

* the shipped artifact's SHA-256 against the code pin AND the manifest;
* track installs verify the pin fail-closed before placing the binary;
* the version identity (picker version string + the binary's own banner
  stamp) is distinguishable from stock XTLS builds;
* the install-path guard: a stock build is REFUSED while any naive
  inbound exists (a stock binary rejects the whole config), and the
  NAIVE track is never silently overwritten by a routine stock update;
* the patched binary actually accepts a naive inbound config (smoke),
  with a stock binary as the rejecting control when one is provided via
  ZAGROS_STOCK_XRAY_BINARY.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.xray import driver as xray_driver  # noqa: E402
from app.cores.drivers.xray import naive_track  # noqa: E402

ASSET = naive_track.naive_asset_path()
pytestmark = pytest.mark.skipif(
    ASSET is None, reason="no NAIVE-track asset pinned for this host")


def _settings(tmp_path: Path, **overrides):
    settings = {
        "executable_path": str(tmp_path / "xray"),
        "assets_path": str(tmp_path / "assets"),
        "config_path": str(tmp_path / "xray_config.json"),
    }
    settings.update(overrides)
    return settings


def _write_config(tmp_path: Path, inbounds: list[dict]) -> None:
    (tmp_path / "xray_config.json").write_text(json.dumps({
        "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}],
    }))


def _stub_stock_install(monkeypatch, tag="v26.11.9"):
    from app.cores import github_install

    calls: list[dict] = []
    monkeypatch.setattr(
        github_install, "install_from_github",
        lambda **kwargs: calls.append(kwargs) or tag)
    return calls


# --------------------------------------------------------------------- #
# artifact + pins
# --------------------------------------------------------------------- #

def test_asset_matches_code_pin_and_manifest():
    assert ASSET is not None
    data = ASSET.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == naive_track.NAIVE_BINARY_SHA256["linux-amd64"]
    assert len(data) == naive_track.NAIVE_BINARY_SIZE["linux-amd64"]
    manifest = (ASSET.parent / "MANIFEST.md").read_text(encoding="utf-8")
    assert digest in manifest
    assert naive_track.NAIVE_TRACK_VERSION in manifest
    assert naive_track.NAIVE_PATCH_SHA256 in manifest
    assert naive_track.NAIVE_UPSTREAM_COMMIT in manifest


def test_binary_version_stamp_distinguishes_naive_track():
    proc = subprocess.run([str(ASSET), "version"], capture_output=True,
                          text=True, timeout=30)
    assert proc.returncode == 0
    # stock builds of the same upstream tag print "Custom" here instead
    assert naive_track.NAIVE_VERSION_STAMP in proc.stdout
    assert "26.11.9" in proc.stdout


def test_verify_bytes_fails_closed_on_mismatch():
    with pytest.raises(CoreError, match="checksum mismatch"):
        naive_track.verify_bytes(b"not the core", "linux", "amd64")
    with pytest.raises(CoreError, match="no NAIVE-track xray build is pinned"):
        naive_track.pinned_sha256("linux", "arm64")


# --------------------------------------------------------------------- #
# track install
# --------------------------------------------------------------------- #

def test_install_naive_track_by_version(tmp_path):
    tag = xray_driver._install_xray(_settings(
        tmp_path, release_version=naive_track.NAIVE_TRACK_VERSION))
    assert tag == naive_track.NAIVE_TRACK_VERSION
    exe = tmp_path / "xray"
    assert hashlib.sha256(exe.read_bytes()).hexdigest() == \
        naive_track.NAIVE_BINARY_SHA256["linux-amd64"]
    assert os.access(exe, os.X_OK)
    assert (tmp_path / ("xray" + xray_driver._MARKER)).read_text().strip() == tag
    assert naive_track.installed_track(str(exe)) == tag


def test_install_naive_track_by_release_track_setting(tmp_path):
    tag = xray_driver._install_xray(_settings(tmp_path, release_track="naive"))
    assert tag == naive_track.NAIVE_TRACK_VERSION
    assert naive_track.installed_track(str(tmp_path / "xray")) == tag


def test_naive_install_from_url_is_verified_fail_closed(tmp_path, monkeypatch):
    # no bundled asset (node-side shape): the URL bytes are pinned-checked
    monkeypatch.setattr(naive_track, "naive_asset_path", lambda *a: None)
    bogus = tmp_path / "bogus.bin"
    bogus.write_bytes(b"definitely not the patched core")
    with pytest.raises(CoreError, match="checksum mismatch"):
        xray_driver._install_xray(_settings(
            tmp_path, release_track="naive",
            naive_asset_url=bogus.as_uri()))
    assert not (tmp_path / "xray").exists()


def test_driver_update_installs_naive_track(tmp_path):
    from app.cores.drivers.xray import XrayDriver

    driver = XrayDriver(_settings(tmp_path))
    result = asyncio.run(driver.update(naive_track.NAIVE_TRACK_VERSION))
    assert result == naive_track.NAIVE_TRACK_VERSION
    assert naive_track.installed_track(str(tmp_path / "xray")) == result


# --------------------------------------------------------------------- #
# version-trap guard
# --------------------------------------------------------------------- #

def test_stock_install_refused_while_naive_inbound_exists(tmp_path, monkeypatch):
    calls = _stub_stock_install(monkeypatch)
    _write_config(tmp_path, [
        {"tag": "vless-in", "protocol": "vless", "port": 443},
        {"tag": "naive-in", "protocol": "naive", "port": 8446},
    ])
    with pytest.raises(CoreError) as excinfo:
        xray_driver._install_xray(_settings(
            tmp_path, release_version="26.11.9"))
    message = str(excinfo.value)
    assert "REFUSING" in message and "naive-in" in message
    assert naive_track.NAIVE_TRACK_VERSION in message
    assert calls == []  # the stock download never started


def test_stock_update_refused_via_driver_update(tmp_path, monkeypatch):
    from app.cores.drivers.xray import XrayDriver

    _stub_stock_install(monkeypatch)
    _write_config(tmp_path, [{"tag": "naive-in", "protocol": "naive", "port": 8446}])
    driver = XrayDriver(_settings(tmp_path))
    with pytest.raises(CoreError, match="REFUSING"):
        asyncio.run(driver.update("26.12.0"))


def test_stock_install_allowed_without_naive_inbounds(tmp_path, monkeypatch):
    calls = _stub_stock_install(monkeypatch, tag="v26.11.9")
    _write_config(tmp_path, [{"tag": "vless-in", "protocol": "vless", "port": 443}])
    tag = xray_driver._install_xray(_settings(
        tmp_path, release_version="26.11.9"))
    assert tag == "v26.11.9"
    assert len(calls) == 1


def test_stock_install_over_naive_track_needs_explicit_replace(tmp_path, monkeypatch):
    # install the track first (no naive inbounds in the config)
    _write_config(tmp_path, [{"tag": "vless-in", "protocol": "vless", "port": 443}])
    xray_driver._install_xray(_settings(tmp_path, release_track="naive"))
    calls = _stub_stock_install(monkeypatch, tag="v26.11.9")
    with pytest.raises(CoreError, match="REFUSING to overwrite the NAIVE-track"):
        xray_driver._install_xray(_settings(
            tmp_path, release_version="26.11.9"))
    assert calls == []
    # the deliberate, named departure works — and clears the track marker
    tag = xray_driver._install_xray(_settings(
        tmp_path, release_version="26.11.9", replace_naive_track=True))
    assert tag == "v26.11.9"
    assert naive_track.installed_track(str(tmp_path / "xray")) is None


def test_naive_inbound_tags_reads_the_config_document(tmp_path):
    _write_config(tmp_path, [
        {"tag": "a", "protocol": "naive"}, {"tag": "b", "protocol": "vless"},
        {"tag": "c", "protocol": "naive"},
    ])
    assert xray_driver._naive_inbound_tags(_settings(tmp_path)) == ["a", "c"]
    assert xray_driver._naive_inbound_tags(
        _settings(tmp_path, config_path=str(tmp_path / "missing.json"))) == []


# --------------------------------------------------------------------- #
# version picker surface
# --------------------------------------------------------------------- #

def test_version_picker_offers_naive_track_beside_upstream(monkeypatch):
    from app.cores import github_install, releases

    monkeypatch.setattr(
        github_install, "fetch_recent_releases",
        lambda repo, limit=10: [{"tag": "v26.11.9", "name": "Xray 26.11.9",
                                 "prerelease": False, "published_at": None}])
    releases.clear_cache()
    out = asyncio.run(releases.recent_releases("xray"))
    tags = [r["tag"] for r in out["releases"]]
    # upstream tags keep their order; the NAIVE track rides beside them
    assert tags[0] == "v26.11.9"
    track_entries = [r for r in out["releases"] if r.get("track") == "naive"]
    assert [r["tag"] for r in track_entries] == [naive_track.NAIVE_TRACK_VERSION]


# --------------------------------------------------------------------- #
# patched-binary smoke (real binary, real config)
# --------------------------------------------------------------------- #

def _naive_config(tmp_path: Path, port: int) -> Path:
    from app.utils.crypto import generate_certificate

    pair = generate_certificate()
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    cert.write_text(pair["cert"])
    key.write_text(pair["key"])
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "naive-in", "listen": "127.0.0.1", "port": port,
            "protocol": "naive",
            "settings": {
                "clients": [{"email": "1.test", "username": "testuser",
                             "password": "secret123"}],
                "network": "tcp,udp",
                "masquerade": {"type": "string",
                               "string": "ordinary web site",
                               "statusCode": 200},
            },
            "streamSettings": {
                "network": "naive", "security": "tls",
                "tlsSettings": {"serverName": "example.com",
                                "certificates": [{
                                    "certificateFile": str(cert),
                                    "keyFile": str(key)}]},
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}],
    }
    path = tmp_path / "naive.json"
    path.write_text(json.dumps(config))
    return path


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_patched_binary_accepts_naive_config(tmp_path):
    config = _naive_config(tmp_path, _free_port())
    proc = subprocess.run([str(ASSET), "run", "-test", "-c", str(config)],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Configuration OK" in proc.stdout


def test_patched_binary_serves_masquerade(tmp_path):
    import ssl
    import urllib.request

    port = _free_port()
    config = _naive_config(tmp_path, port)
    proc = subprocess.Popen([str(ASSET), "run", "-c", str(config)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        body = None
        for _ in range(50):
            try:
                with urllib.request.urlopen(
                        f"https://127.0.0.1:{port}/", context=ctx,
                        timeout=2) as resp:
                    body = resp.read().decode()
                break
            except Exception:  # noqa: BLE001 — listener not up yet
                if proc.poll() is not None:
                    raise AssertionError(
                        f"patched core exited early: {proc.stdout.read()}")
                import time
                time.sleep(0.2)
        assert body == "ordinary web site"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_stock_binary_rejects_naive_config(tmp_path):
    stock = os.environ.get("ZAGROS_STOCK_XRAY_BINARY")
    if not stock or not Path(stock).is_file():
        pytest.skip("no stock xray binary provided "
                    "(ZAGROS_STOCK_XRAY_BINARY) for the control")
    config = _naive_config(tmp_path, _free_port())
    proc = subprocess.run([stock, "run", "-test", "-c", str(config)],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0
    assert "naive" in (proc.stdout + proc.stderr)
