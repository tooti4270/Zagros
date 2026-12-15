"""Upstream release discovery for cores that ship from GitHub releases.

Both halves of the panel need the same thing — "which versions of this core
exist?" — the master for its own installs, and the node view for a core that
is installed on a node. The node's drivers are a vendored copy of these ones,
so the answer is the same list either way; what differs is only *who asks*.

Kept in one place so the caching, the "this core has no release feed" case and
the error messages cannot drift apart between the two routes.
"""
from __future__ import annotations

import asyncio
import time

from app.cores.registry import available_drivers, get_driver_class

# Release lists change rarely (a new core release every few weeks) and every
# lookup is a network call, so they are cached per core for a short while.
_CACHE: dict[str, tuple[float, list[dict]]] = {}
_TTL_SECONDS = 600.0


def clear_cache() -> None:
    """Forget every cached release list (tests, and after a forced refresh)."""
    _CACHE.clear()


class NoReleaseFeed(Exception):
    """The core has no upstream release list (it is installed by the OS)."""


def release_repo(core_id: str) -> str:
    """The GitHub repo a core's binaries come from, or '' when none."""
    if core_id not in available_drivers():
        raise KeyError(core_id)
    return get_driver_class(core_id).metadata.release_repo or ""


async def recent_releases(core_id: str, limit: int = 10) -> dict:
    """Recent upstream release tags for one core, newest first.

    Raises :class:`KeyError` for an unknown core and :class:`NoReleaseFeed`
    for a core the OS installs instead — both are 404s at the API boundary,
    but they need different words attached to them.
    """
    repo = release_repo(core_id)          # KeyError for an unknown core
    if core_id == "wireguard":
        repo = "amnezia-vpn/amneziawg"    # picker list below, no feed
    if not repo:
        raise NoReleaseFeed(
            f"core '{core_id}' is not GitHub-release managed — no version "
            "list is available (install uses the OS package)")

    if core_id == "wireguard":
        # AmneziaWG generation picker (the operator's requirement, Nova-style):
        # not an upstream release feed — both generations are pinned,
        # SHA-256-verified, self-built tooling baked side by side in
        # the panel/node images (vendor/amneziawg/manifest.json).
        # Picking one routes through update(version), which switches
        # the tooling set preserving accounts/inbounds/keys.
        return {"core": core_id, "repo": "amnezia-vpn/amneziawg", "releases": [
            {"tag": "awg-1.0",
             "name": ("AmneziaWG 1.0 — compatible with every AmneziaWG "
                      "client app (tools 1.0.20260618-2, go 0.2.19)"),
             "prerelease": False, "published_at": None, "track": "awg"},
            {"tag": "awg-3.1",
             "name": ("AmneziaWG 3.1 — stronger DPI resistance (header "
                      "protection, S3/S4, signature packets); client app "
                      "must support 3.1 (tools 3.1.20260812, "
                      "go 3.1.20261116)"),
             "prerelease": False, "published_at": None, "track": "awg"},
        ]}

    now = time.monotonic()
    cached = _CACHE.get(core_id)
    if cached and now - cached[0] < _TTL_SECONDS:
        releases = cached[1]
    else:
        from app.cores.github_install import fetch_recent_releases

        releases = await asyncio.to_thread(
            fetch_recent_releases, repo, limit=limit)
        _CACHE[core_id] = (now, releases)
    out = list(releases[: max(1, min(limit, 30))])
    if core_id == "hysteria2-apernet":
        # apernet publishes several tracks in one repo (app/, core/…);
        # only the app track carries the daemon binary this core runs
        out = [r for r in out
               if str(r.get("tag") or "").startswith("app/")]
    if core_id == "xray":
        # The NAIVE track is not an upstream release — it is Zagros' own
        # pinned patched build (app/cores/assets/xray-naive/MANIFEST.md),
        # offered beside the XTLS tags so the picker can install it (and
        # so an operator can SEE why a stock update is refused while
        # naive inbounds exist). Picking it routes through the same
        # update(version) path; _install_xray recognises the track
        # version and installs the pinned artifact instead of GitHub.
        from app.cores.drivers.xray.naive_track import NAIVE_TRACK_VERSION

        out.append({
            "tag": NAIVE_TRACK_VERSION,
            "name": ("NAIVE track — Zagros' pinned patched Xray "
                     "(NaiveProxy; self-built, see core assets manifest)"),
            "prerelease": False,
            "published_at": None,
            "track": "naive",
        })
    if core_id == "sing-box":
        # Vendored stats-enabled builds (with_v2ray_api — upstream
        # ships none): the 1.14 line is panel-pinned (exact bytes
        # bundled, SHA-256 verified at install; brings Snell v5),
        # 1.12.4 is the rollback vendor release. Offered beside the
        # upstream tags so the picker installs them like a native core;
        # picking an upstream tag while stats are on is refused by the
        # installer (it would silently kill per-user accounting).
        from app.cores.drivers.singbox.vendor_track import (
            VENDOR_DEFAULT_VERSION, VENDOR_ROLLBACK_VERSIONS)

        out.append({
            "tag": VENDOR_DEFAULT_VERSION,
            "name": (f"vendored v{VENDOR_DEFAULT_VERSION} — Zagros "
                     "stats-enabled build (with_v2ray_api, panel-pinned; "
                     "Snell v5)"),
            "prerelease": False,
            "published_at": None,
            "track": "vendor",
        })
        for version in VENDOR_ROLLBACK_VERSIONS:
            out.append({
                "tag": version,
                "name": (f"vendored v{version} — Zagros stats-enabled "
                         "build (rollback; no Snell)"),
                "prerelease": False,
                "published_at": None,
                "track": "vendor",
            })
    return {"core": core_id, "repo": repo, "releases": out}
