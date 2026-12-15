"""Panel-served pinned vendored sing-box builds (stats-enabled).

WHY THIS EXISTS: no official sing-box release ships the ``with_v2ray_api``
build tag, so per-user accounting is impossible on upstream binaries.
Zagros therefore vendors its own build of the SAME upstream tag compiled
with that tag's own release tag-list plus ``with_v2ray_api`` (see
``.github/workflows/vendor-singbox.yml`` for the GitHub-Actions route and
``app/cores/assets/singbox-vendor/MANIFEST.md`` for full provenance).

The 1.14 line (Snell v5) is served from the panel itself, exactly like
the NAIVE-track Xray (``app/cores/drivers/xray/naive_track.py``): the
exact bytes live in ``app/cores/assets/singbox-vendor/`` and every
install verifies the SHA-256 pin below before the binary is placed —
fail-closed (§1 L3). Older vendored versions (the 1.12.4 rollback) keep
installing from the ZagrosGM vendor releases, checksum-verified the
same way, via ``backend._vendored_checksum``.
"""
from __future__ import annotations

import hashlib
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError

#: the vendored version fresh installs pin by default (Snell v5 line)
VENDOR_DEFAULT_VERSION = "1.14.8"
#: upstream tag/commit the pinned build was compiled from
VENDOR_UPSTREAM_TAG = "v1.14.8"
VENDOR_UPSTREAM_COMMIT = "b5576563db0e9cd475f2140d40c269e99dab0085"
#: release tag-list of the upstream tag (release/DEFAULT_BUILD_TAGS_OTHERS)
#: plus with_v2ray_api — the accounting tag upstream never ships.
VENDOR_BUILD_TAGS = (
    "with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,"
    "with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,"
    "with_usbip,with_openvpn,with_openconnect,badlinkname,"
    "tfogo_checklinkname0,with_v2ray_api"
)
#: sha256 of the shipped binaries, keyed version -> "<os>-<arch>".
#: Kept in agreement with app/cores/assets/singbox-vendor/MANIFEST.md
#: by tests.
VENDOR_BINARY_SHA256: dict[str, dict[str, str]] = {
    "1.14.8": {
        "linux-amd64": "f52733e44fff94280fcb16f4105487dacadeef1d0c7039edc40ee21e2589bfb9",
        "linux-arm64": "445e001cc0fd8d5afac81635dc72d48893c4b3fad45fac67de580d7a84fab5cb",
    },
}
VENDOR_BINARY_SIZE: dict[str, dict[str, int]] = {
    "1.14.8": {
        "linux-amd64": 81_625_214,
        "linux-arm64": 76_152_958,
    },
}
#: older vendored versions installable for rollback (ZagrosGM vendor
#: releases, sha256sums-verified at install time — not bundled here).
VENDOR_ROLLBACK_VERSIONS = ("1.12.4",)

ASSETS_DIR = Path(__file__).resolve().parents[2] / "assets" / "singbox-vendor"


def pinned_versions() -> tuple[str, ...]:
    """Versions whose exact bytes this panel build ships."""
    return tuple(VENDOR_BINARY_SHA256)


def is_panel_pinned(version: str | None) -> bool:
    return bool(version) and str(version).lstrip("v") in VENDOR_BINARY_SHA256


def asset_filename(version: str, system: str, arch: str) -> str:
    return f"sing-box-{version}-{system}-{arch}"


def vendor_asset_path(version: str, system: str | None = None,
                      arch: str | None = None) -> Path | None:
    """The pinned local asset for (version, os, arch), or None when this
    build does not ship one."""
    if system is None or arch is None:
        from app.cores.github_install import host_arch, host_os

        system = system or host_os()
        arch = arch or host_arch()
    if f"{system}-{arch}" not in VENDOR_BINARY_SHA256.get(version, {}):
        return None
    path = ASSETS_DIR / asset_filename(version, system, arch)
    return path if path.is_file() else None


def pinned_sha256(version: str, system: str, arch: str) -> str:
    try:
        return VENDOR_BINARY_SHA256[version][f"{system}-{arch}"]
    except KeyError:
        raise CoreError(
            f"no panel-pinned vendored sing-box v{version} build exists "
            f"for {system}/{arch} — refusing to install an unpinned "
            "binary (§1 L3)."
        ) from None


def verify_bytes(data: bytes, version: str, system: str, arch: str) -> None:
    """Fail-closed integrity check of vendored sing-box binary bytes."""
    expected = pinned_sha256(version, system, arch)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise CoreError(
            f"vendored sing-box v{version} checksum mismatch for "
            f"{system}/{arch}: expected sha256 {expected}, got {actual} "
            "— refusing to install a binary whose integrity could not "
            "be verified (§1 L3)."
        )


def _fetch_asset_bytes(settings: dict[str, Any], version: str,
                       system: str, arch: str) -> bytes:
    """Binary bytes from the panel-served asset, or from the operator-set
    ``singbox_asset_url`` (node installs fetch the same pinned artifact
    from their panel). Either way the caller verifies the pin first."""
    path = vendor_asset_path(version, system, arch)
    if path is not None:
        return path.read_bytes()
    url = str(settings.get("singbox_asset_url") or "").strip()
    if url:
        req = urllib.request.Request(url, headers={"User-Agent": "zagros-panel"})
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:  # noqa: S310 — operator-configured panel URL
                return resp.read()
        except (urllib.error.URLError, TimeoutError) as exc:
            raise CoreError(
                f"download of the vendored sing-box v{version} from "
                f"{url} failed: {exc}"
            ) from exc
    raise CoreError(
        f"no vendored sing-box v{version} asset for {system}/{arch} is "
        "bundled with this panel build and no 'singbox_asset_url' "
        "setting points at the panel-served artifact — cannot install "
        "the pinned build."
    )


def install_vendor_build(settings: dict[str, Any], version: str,
                         target_executable: str) -> str:
    """Install the panel-pinned vendored sing-box *version* at
    *target_executable*. Verifies the SHA-256 pin BEFORE placement
    (fail-closed), installs atomically with exec permissions, and
    returns the version."""
    from app.cores.github_install import _install_bytes, host_arch, host_os

    system, arch = host_os(), host_arch()
    data = _fetch_asset_bytes(settings, version, system, arch)
    verify_bytes(data, version, system, arch)
    _install_bytes(data, target_executable)
    return version
