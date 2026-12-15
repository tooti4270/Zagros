"""AmneziaWG install routes — the in-image route and its fallbacks.

The panel/node images bake the pinned, SHA-256-verified AmneziaWG
tooling at build time (vendor/amneziawg/manifest.json + the Dockerfile
``amneziawg-*-build`` stages), because Debian has no Amnezia PPA route:
before this, a panel image redeploy silently dropped the manually
installed tools and AWG broke until an operator reinstalled them.

Covered here:
  * route 1 (in-image): awg/awg-quick on PATH → install_packages runs
    NO package manager for the AWG tools themselves;
  * route 1 with a missing generic helper (ip/iptables): only that
    helper is installed — the PPA route must not run and fail just
    because a helper is absent;
  * no route at all: install still fails loudly (fail-closed);
  * the manifest pins and the Dockerfile agree (pptp-resources style).

Run: pytest tests/cores/test_amneziawg_install.py -v
"""
from __future__ import annotations

import json
import sys
import types as _types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.cores import CoreError  # noqa: E402
from app.cores.drivers.wireguard.backend import LocalAmneziaWgBackend  # noqa: E402


def _bindir(tmp_path: Path, tools: list[str]) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for tool in tools:
        exe = bindir / tool
        exe.write_text("#!/bin/sh\nexit 0\n")
        exe.chmod(0o755)
    return bindir


def _backend(tmp_path: Path) -> LocalAmneziaWgBackend:
    return LocalAmneziaWgBackend(
        {"interface": "mzawg0", "work_dir": str(tmp_path / "wd")})


def _forbid_run(backend: LocalAmneziaWgBackend) -> None:
    def _boom(argv, **kwargs):  # noqa: ANN001, ANN202
        raise AssertionError(f"package manager must not run, got {argv}")
    backend._run = _boom  # type: ignore[method-assign]


def test_image_route_needs_no_package_manager(tmp_path, monkeypatch):
    bindir = _bindir(tmp_path, ["awg", "awg-quick", "ip", "iptables"])
    monkeypatch.setenv("PATH", str(bindir))
    backend = _backend(tmp_path)
    _forbid_run(backend)
    assert backend.is_installed()
    assert backend._image_route_present()
    result = backend.install_packages()
    assert "image-baked" in result


def test_image_route_installs_only_missing_helpers(tmp_path, monkeypatch):
    bindir = _bindir(tmp_path, ["awg", "awg-quick", "apt-get"])
    monkeypatch.setenv("PATH", str(bindir))
    backend = _backend(tmp_path)
    calls: list[list[str]] = []

    def _record(argv, **kwargs):  # noqa: ANN001, ANN202
        calls.append(list(argv))
        return "ok"
    backend._run = _record  # type: ignore[method-assign]

    backend.install_packages()
    installs = [argv for argv in calls if "install" in argv]
    assert len(installs) == 1
    joined = " ".join(installs[0])
    assert "iproute2" in joined and "iptables" in joined
    assert "amneziawg" not in joined  # the tools themselves never reinstall
    assert not any("add-apt-repository" in " ".join(argv) for argv in calls)


def test_no_route_still_fails_loudly(tmp_path, monkeypatch):
    bindir = _bindir(tmp_path, [])  # nothing on PATH at all
    monkeypatch.setenv("PATH", str(bindir))
    backend = _backend(tmp_path)
    assert not backend.is_installed()
    assert not backend._image_route_present()
    with pytest.raises(CoreError):
        backend.install_packages()


def test_manifest_pins_are_exact():
    manifest = json.loads((ROOT / "vendor/amneziawg/manifest.json").read_text())
    assert manifest["tools"]["version"] == "1.0.20260618-2"
    assert manifest["tools"]["sha256"] == (
        "cbda09c90d0740b6c3d39622da9f96cfdc2b83459d45973aadd7bf77518fdf10")
    assert manifest["tools"]["source"].endswith("v1.0.20260618-2")
    assert manifest["userspace"]["version"] == "0.2.19"
    assert manifest["userspace"]["sha256"] == (
        "d2fde8df81199e2350b43f387fe79b3056a2278457504fa1f91cd170cb0f474b")
    assert manifest["userspace"]["source"].endswith("v0.2.19")
    assert manifest["userspace"]["go_version"] == "1.24.4"


def test_dockerfile_bakes_the_pinned_tooling():
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "vendor/amneziawg/manifest.json" in dockerfile
    assert "amneziawg-tools-build" in dockerfile
    assert "amneziawg-go-build" in dockerfile
    assert "golang:1.24.4-bookworm" in dockerfile
    assert dockerfile.count("sha256sum -c") >= 3  # accel-ppp + both AWG sources
    assert "/usr/local/bin/awg" in dockerfile
    assert "/usr/local/bin/awg-quick" in dockerfile
    assert "/usr/local/bin/amneziawg-go" in dockerfile
    assert "amneziawg-tools-1.0.20260618-2" in dockerfile
    assert "amneziawg-go-0.2.19" in dockerfile
