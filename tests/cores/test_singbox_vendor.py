"""Panel-pinned vendored sing-box (1.14 stats-enabled build): asset
integrity against code pin + manifest, fail-closed install, picker
entries, and the binary accepting snell + v2ray_api configs."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.singbox import vendor_track  # noqa: E402

VERSION = vendor_track.VENDOR_DEFAULT_VERSION
ASSET = vendor_track.vendor_asset_path(VERSION)
pytestmark = pytest.mark.skipif(
    ASSET is None, reason="no vendored sing-box asset pinned for this host")


def test_asset_matches_pin_size_and_manifest():
    data = ASSET.read_bytes()
    from app.cores.github_install import host_arch, host_os

    key = f"{host_os()}-{host_arch()}"
    digest = hashlib.sha256(data).hexdigest()
    assert digest == vendor_track.VENDOR_BINARY_SHA256[VERSION][key]
    assert len(data) == vendor_track.VENDOR_BINARY_SIZE[VERSION][key]
    manifest = (vendor_track.ASSETS_DIR / "MANIFEST.md").read_text()
    assert digest in manifest
    assert vendor_track.VENDOR_UPSTREAM_COMMIT in manifest
    # both arches pinned (panel + node coverage, no fake arm64)
    assert set(vendor_track.VENDOR_BINARY_SHA256[VERSION]) == {
        "linux-amd64", "linux-arm64"}


def test_install_verifies_pin_fail_closed(tmp_path):
    target = tmp_path / "sing-box"
    assert vendor_track.install_vendor_build({}, VERSION, str(target)) == VERSION
    assert target.stat().st_mode & 0o111
    with pytest.raises(CoreError, match="checksum mismatch"):
        vendor_track.verify_bytes(b"tampered", VERSION, "linux", "amd64")
    with pytest.raises(CoreError, match="no panel-pinned"):
        vendor_track.pinned_sha256("9.9.9", "linux", "amd64")


def test_binary_version_snell_and_v2ray_api(tmp_path):
    out = subprocess.run([str(ASSET), "version"], capture_output=True,
                         text=True, timeout=30)
    assert f"sing-box version v{VERSION}" in out.stdout
    config = {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "snell", "tag": "snell-in", "listen": "127.0.0.1",
            "listen_port": 0, "version": 5, "psk": "server-psk",
            "users": [{"name": "1.alice", "userkey": "userkey-secret"}],
            "obfs_mode": "http",
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "experimental": {"v2ray_api": {
            "listen": "127.0.0.1:0",
            "stats": {"enabled": True, "inbounds": ["snell-in"],
                      "outbounds": ["direct"], "users": ["1.alice"]}}},
    }
    path = tmp_path / "probe.json"
    path.write_text(json.dumps(config))
    proc = subprocess.run([str(ASSET), "check", "-c", str(path)],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_backend_default_and_panel_pinned_install(tmp_path):
    from app.cores.drivers.singbox.backend import LocalSingBoxBackend

    backend = LocalSingBoxBackend({
        "work_dir": str(tmp_path), "executable_path": "sing-box",
        "stats_enabled": True,
    })
    tag = backend.install_binary()  # default = vendored 1.14 line
    assert tag == VERSION
    assert backend.version() == VERSION
    assert backend.probe_v2ray_support() is True


def test_picker_offers_vendored_and_rollback(monkeypatch):
    import asyncio

    from app.cores import releases

    async def fake_fetch(repo, limit=10):
        return [{"tag": "v1.14.8", "name": "upstream", "prerelease": False,
                 "published_at": None}]

    monkeypatch.setattr(
        "app.cores.github_install.fetch_recent_releases",
        lambda repo, limit=10: [{"tag": "v1.14.8", "name": "upstream",
                                 "prerelease": False,
                                 "published_at": None}])
    releases.clear_cache()
    try:
        out = asyncio.run(releases.recent_releases("sing-box"))
    finally:
        releases.clear_cache()
    tags = [(r["tag"], r.get("track")) for r in out["releases"]]
    assert (VERSION, "vendor") in tags
    assert ("1.12.4", "vendor") in tags
