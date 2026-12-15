"""Bug hunt §1 L3: core binaries (and the lego ACME client) were
downloaded and executed with the version pinned but NO integrity
check on most paths — the github_install sha256 parameter existed
but almost nobody passed one. Installs now fail closed: a SHA-256
must be obtained (explicit pin, the release asset's GitHub-computed
digest, or the publisher's checksum manifest beside the asset) and
verified before anything is installed or executed.
"""
from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

import pytest  # noqa: E402

from app.cores import github_install  # noqa: E402
from app.cores.exceptions import CoreError  # noqa: E402
from app.platform import acme  # noqa: E402

BLOB = b"\x7fELF-fake-core-binary"
GOOD = hashlib.sha256(BLOB).hexdigest()


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_parse_checksum_manifest_formats():
    parse = github_install._parse_checksum_manifest
    assert parse(f"{GOOD}  core-linux-amd64.tar.gz\n", "core-linux-amd64.tar.gz") == GOOD
    assert parse(f"{GOOD} *core-linux-amd64.tar.gz\n", "core-linux-amd64.tar.gz") == GOOD
    assert parse(f"SHA2-256(core-linux-amd64.tar.gz)= {GOOD}\n",
                 "core-linux-amd64.tar.gz") == GOOD
    assert parse(f"{GOOD}  other.tar.gz\n", "core-linux-amd64.tar.gz") is None


def test_latest_install_uses_release_asset_digest(monkeypatch, tmp_path):
    monkeypatch.setattr(github_install, "fetch_latest_release", lambda repo: {
        "tag_name": "v9.9.9",
        "assets": [{"name": "core-linux-amd64",
                    "browser_download_url": "https://example.invalid/dl",
                    "digest": f"sha256:{GOOD}"}]})
    monkeypatch.setattr(github_install, "_open",
                        lambda url, timeout: _Resp(BLOB))
    target = str(tmp_path / "core")
    tag = github_install.install_from_github(
        repo="Example/core", target_executable=target,
        asset_match=lambda n: n == "core-linux-amd64")
    assert tag == "v9.9.9"
    assert Path(target).read_bytes() == BLOB


def test_latest_install_rejects_digest_mismatch(monkeypatch, tmp_path):
    monkeypatch.setattr(github_install, "fetch_latest_release", lambda repo: {
        "tag_name": "v9.9.9",
        "assets": [{"name": "core-linux-amd64",
                    "browser_download_url": "https://example.invalid/dl",
                    "digest": "sha256:" + "00" * 32}]})
    monkeypatch.setattr(github_install, "_open",
                        lambda url, timeout: _Resp(BLOB))
    with pytest.raises(CoreError):
        github_install.install_from_github(
            repo="Example/core", target_executable=str(tmp_path / "core"),
            asset_match=lambda n: n == "core-linux-amd64")
    assert not (tmp_path / "core").exists()


def test_pinned_install_without_any_checksum_fails_closed(monkeypatch, tmp_path):
    def fake_open(url, timeout):
        if "api.github.com" in url or any(
                s in url for s in (".sha256", ".dgst", "checksums")):
            raise urllib.error.URLError("no checksum published")
        return _Resp(BLOB)

    monkeypatch.setattr(github_install, "_open", fake_open)
    with pytest.raises(CoreError, match="checksum"):
        github_install.install_from_github(
            repo="Example/core", target_executable=str(tmp_path / "core"),
            asset_match=lambda n: True,
            pinned=("v1.0.0", "core-linux-amd64"))
    assert not (tmp_path / "core").exists()


def _lego_tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"\x7fELF-fake-lego"
        info = tarfile.TarInfo("lego")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_lego_download_is_checksum_verified(monkeypatch, tmp_path):
    payload = _lego_tarball()
    good = hashlib.sha256(payload).hexdigest()
    state = {"digest": "00" * 32}

    class _HttpResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=0):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "checksums" in url:
            name = f"lego_{acme._LEGO_PINNED_VERSION}_linux_amd64.tar.gz"
            return _HttpResp(f"{state['digest']}  {name}\n".encode())
        return _HttpResp(payload)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    run = lambda argv, timeout=0: type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with pytest.raises(acme.ACMEError):
        acme.ensure_lego(data_dir=str(tmp_path / "bad"), run=run)
    state["digest"] = good
    path = acme.ensure_lego(data_dir=str(tmp_path / "good"), run=run)
    assert Path(path).read_bytes() == b"\x7fELF-fake-lego"
