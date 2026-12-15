"""The NAIVE track of the Xray core — Zagros' self-built, pinned patched Xray.

Stock XTLS Xray has no NaiveProxy server. The vpn-ui fork's patch set adds
one (``proxy/naive`` + ``transport/internet/naive`` with in-core
masquerade) to upstream v26.11.9, but that build is published nowhere with
checksums, so Zagros builds it itself as a **separate install track** of
the xray core (the operator's explicit decision, 10 Dec 2026 — see
``app/cores/assets/xray-naive/MANIFEST.md`` for full provenance).

Rules of the track:

* The binary is a panel-served, pinned artifact: the exact bytes live in
  ``app/cores/assets/xray-naive/`` and every install verifies the SHA-256
  pin below before the binary is placed — fail-closed (§1 L3), exactly
  like every other pinned install in this codebase.
* Its identity is distinguishable from stock XTLS builds everywhere:
  track version ``26.11.9-naive.1`` in the version picker/install path,
  and the binary's own ``xray version`` banner carries the
  ``zagros-naive-26.11.9-1`` stamp (stock builds say ``Custom``).
* Installing the track writes a marker (``<executable>.zagros-naive-track``)
  beside the binary. The stock install path in ``driver.py`` refuses to
  overwrite the track silently — and refuses stock installs outright
  while any ``naive`` inbound exists, because a stock binary rejects the
  whole config (one unknown protocol fails EVERY xray inbound, not just
  the naive ones).
"""
from __future__ import annotations

import hashlib
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError

#: picker/install identity of the NAIVE track (never an upstream tag)
NAIVE_TRACK_VERSION = "26.11.9-naive.1"
#: the stamp burned into the binary (``xray version`` output token)
NAIVE_VERSION_STAMP = "zagros-naive-26.11.9-1"
#: upstream base the patch set is applied to
NAIVE_UPSTREAM_TAG = "v26.11.9"
NAIVE_UPSTREAM_COMMIT = "676eaf66f8f05d4d558ee7a74b4736623d3feeb9"
#: sha256 of pw-panel-core.patch (the fork's patch set, 13,511 lines)
NAIVE_PATCH_SHA256 = "67f4a4032900ec71a8815048f5cc380298f34318b41abd58c8495810eeb7cfb3"
#: sha256 of the shipped binaries, keyed ``<os>-<arch>`` — the install pin.
#: Kept in agreement with app/cores/assets/xray-naive/MANIFEST.md by tests.
NAIVE_BINARY_SHA256: dict[str, str] = {
    "linux-amd64": "a7ef410c0e0f7dc0c044fd8a2dad7030bcd36b39ec6e4ce997fc11eac2dad448",
}
NAIVE_BINARY_SIZE: dict[str, int] = {
    "linux-amd64": 33_202_300,
}

ASSETS_DIR = Path(__file__).resolve().parents[2] / "assets" / "xray-naive"

#: marker written beside a NAIVE-track binary: ``<executable>`` + this suffix
NAIVE_MARKER_SUFFIX = ".zagros-naive-track"


def _host_key() -> str:
    from app.cores.github_install import host_arch, host_os

    return f"{host_os()}-{host_arch()}"


def asset_filename(system: str, arch: str) -> str:
    return f"xray-{system}-{arch}"


def naive_asset_path(system: str | None = None, arch: str | None = None) -> Path | None:
    """The pinned local asset for (os, arch), or None when this build does
    not ship one (only linux-amd64 is built — honestly, no fake coverage)."""
    if system is None or arch is None:
        from app.cores.github_install import host_arch, host_os

        system = system or host_os()
        arch = arch or host_arch()
    if f"{system}-{arch}" not in NAIVE_BINARY_SHA256:
        return None
    path = ASSETS_DIR / asset_filename(system, arch)
    return path if path.is_file() else None


def pinned_sha256(system: str, arch: str) -> str:
    try:
        return NAIVE_BINARY_SHA256[f"{system}-{arch}"]
    except KeyError:
        raise CoreError(
            f"no NAIVE-track xray build is pinned for {system}/{arch} "
            f"(pinned: {', '.join(sorted(NAIVE_BINARY_SHA256))}) — refusing "
            "to install an unpinned binary (§1 L3)."
        ) from None


def verify_bytes(data: bytes, system: str, arch: str) -> None:
    """Fail-closed integrity check of NAIVE-track binary bytes."""
    expected = pinned_sha256(system, arch)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise CoreError(
            f"NAIVE-track xray checksum mismatch for {system}/{arch}: "
            f"expected sha256 {expected}, got {actual} — refusing to "
            "install a binary whose integrity could not be verified (§1 L3)."
        )


def is_naive_track_request(settings: dict[str, Any]) -> bool:
    """True when an install request names the NAIVE track — via the
    dedicated ``release_track`` setting or the track version string the
    version picker hands to ``update()``."""
    if str(settings.get("release_track") or "").strip().lower() == "naive":
        return True
    version = str(settings.get("release_version") or "").strip().lstrip("v")
    return version == NAIVE_TRACK_VERSION


def naive_marker_path(executable: str) -> str:
    return executable + NAIVE_MARKER_SUFFIX


def installed_track(executable: str) -> str | None:
    """The NAIVE track version installed at *executable*, or None."""
    try:
        with open(naive_marker_path(executable), encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _fetch_asset_bytes(settings: dict[str, Any], system: str, arch: str) -> bytes:
    """Binary bytes from the panel-served asset, or from the operator-set
    ``naive_asset_url`` (node installs fetch the same pinned artifact from
    their panel). Either way the caller verifies the pin before install."""
    path = naive_asset_path(system, arch)
    if path is not None:
        return path.read_bytes()
    url = str(settings.get("naive_asset_url") or "").strip()
    if url:
        req = urllib.request.Request(url, headers={"User-Agent": "zagros-panel"})
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:  # noqa: S310 — operator-configured panel URL
                return resp.read()
        except (urllib.error.URLError, TimeoutError) as exc:
            raise CoreError(
                f"download of the NAIVE-track xray from {url} failed: {exc}"
            ) from exc
    raise CoreError(
        f"no NAIVE-track xray asset for {system}/{arch} is bundled with "
        "this panel build and no 'naive_asset_url' setting points at the "
        "panel-served artifact — cannot install the NAIVE track."
    )


def install_naive_track(settings: dict[str, Any]) -> str:
    """Install the pinned NAIVE-track binary at ``settings['executable_path']``.

    Verifies the SHA-256 pin BEFORE placement (fail-closed), installs
    atomically with exec permissions, stamps the track marker, and returns
    the track version. Geo data files are shared with the stock track —
    the official Xray zip's geoip/geosite are only fetched on stock
    installs, so a NAIVE-track install keeps whatever assets already sit
    in ``assets_path`` (a first-ever install should install stock once, or
    the geo files via the panel's geofile updater).
    """
    from app.cores.github_install import _install_bytes, host_arch, host_os

    system, arch = host_os(), host_arch()
    executable = settings["executable_path"]
    data = _fetch_asset_bytes(settings, system, arch)
    verify_bytes(data, system, arch)
    _install_bytes(data, executable)
    marker = naive_marker_path(executable)
    with open(marker, "w", encoding="utf-8") as fh:
        fh.write(NAIVE_TRACK_VERSION + "\n")
    os.chmod(marker, 0o644)
    return NAIVE_TRACK_VERSION


def clear_naive_marker(executable: str) -> None:
    try:
        os.remove(naive_marker_path(executable))
    except FileNotFoundError:
        pass
