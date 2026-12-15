"""Nova-style node onboarding: panel-first creation + automatic pairing.

The panel mints the one-time token (operator intent, sudo-only), the
operator pastes ONE command on the new server, and the panel pairs the
node on its own — no manual fingerprint ceremony. The token is the
authorisation: single-use, bound to the one pending node record, and
dead 30 minutes after it was minted.

This must not reopen bug hunt §1 H2: automatic pairing is allowed ONLY
while a fresh panel-minted token is live on a node that has not finished
pairing. A row without a live token (the H2 test fixtures, legacy rows)
still refuses — see tests/test_dwave_s1h2_node_repair.py, which must
keep passing unchanged.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as _dt
import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_NEED = ("sqlalchemy", "fastapi")
_HAS = all(importlib.util.find_spec(m) for m in _NEED)
pytestmark = pytest.mark.skipif(not _HAS, reason="full panel requirements not installed")

FP = "a" * 64


def _migrate(env: dict[str, str]) -> None:
    r = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"),
         "upgrade", "head"], cwd=ROOT, env=env,
        capture_output=True, text=True, timeout=300, check=False)
    assert r.returncode == 0, f"alembic upgrade failed:\n{r.stderr}"


@pytest.fixture(scope="module")
def env_runtime(tmp_path_factory):
    db = tmp_path_factory.mktemp("node-onboarding") / "zagros.db"
    env = {
        **os.environ,
        "ZAGROS_DATABASE_URL": f"sqlite:///{db}",
        "SQLALCHEMY_DATABASE_URL": f"sqlite:///{db}",
        "ZAGROS_SECRET_KEY": "node-onboarding-test-key-0123456789",
        "ZAGROS_ALEMBIC_INI": str(ROOT / "alembic.ini"),
    }
    with pytest.MonkeyPatch.context() as mp:
        for var in env:
            mp.setenv(var, env[var])
        _migrate(env)
        from app.platform.runtime import PlatformRuntime

        rt = PlatformRuntime.from_env()
        rt.verify_schema()
    return rt


@pytest.fixture()
def fast_ref(monkeypatch):
    """create_node() resolves the scripts ref over the network; pin it."""
    from app.nodes import service

    monkeypatch.setattr(service, "installer_scripts_ref", lambda: "main")
    return service


def _row(runtime, node_id):
    from app.persistence.models import NodeModel

    with runtime.session_factory() as session:
        row = session.get(NodeModel, node_id)
        session.expunge(row)
        return row


def _set_expiry(runtime, node_id, when):
    from app.persistence.models import NodeModel

    with runtime.session_factory() as session:
        row = session.get(NodeModel, node_id)
        row.registration_token_expires_at = when
        session.commit()


def _create(runtime, name):
    from app.nodes.models import NodeCreate
    from app.nodes import service

    return asyncio.run(service.create_node(runtime, NodeCreate(
        name=name, address="198.51.100.7", port=62050, api_port=62051)))


def _pair_rig(monkeypatch, service, *, fingerprint=FP, node_id="node-abc"):
    """Fake the transport half of pairing; the real pair() logic runs."""
    calls: dict = {}

    async def fake_discover(runtime, nid):
        return service.Discovery(reachable=True, node_id=node_id,
                                 certificate_sha256=fingerprint,
                                 pending_token=True, registered=False)

    class FakeRegistrationClient:
        def __init__(self, *args, **kwargs):
            pass

        def register(self, panel_id, offered):
            calls["panel_id"] = panel_id
            calls["token"] = offered
            return {"node_id": node_id, "agent_version": "9.9.9",
                    "signing_key": base64.b64encode(b"\x07" * 32).decode("ascii")}

    async def fake_converge(runtime, nid, core_ids=None):
        calls["converged"] = nid

    monkeypatch.setattr(service, "discover", fake_discover)
    monkeypatch.setattr(service, "fetch_pinned_certificate",
                        lambda address, port, fp: ("CERT-PEM", fp))
    monkeypatch.setattr(service, "ZagrosNodeClient", FakeRegistrationClient)
    monkeypatch.setattr(service, "converge_node", fake_converge)
    return calls


# --------------------------------------------------------------------------- #
# minting                                                                     #
# --------------------------------------------------------------------------- #

def test_create_node_mints_a_bounded_single_use_token(env_runtime, fast_ref):
    service = fast_ref
    node, installer = _create(env_runtime, "onb_mint")

    assert node.status == "pending"
    token = installer.registration_token
    assert token and token in installer.command
    row = _row(env_runtime, node.id)
    # only the hash + a sealed copy are stored, and the hash matches
    assert row.registration_token_hash == hashlib.sha256(token.encode()).hexdigest()
    # the mint is bounded: an expiry ~30 minutes out is recorded
    expires = row.registration_token_expires_at
    assert expires is not None
    now = _dt.datetime.now(_dt.timezone.utc)
    assert now < expires <= now + _dt.timedelta(minutes=31)
    assert installer.token_expires_at is not None
    # the view exposes the deadline so the dashboard can show it
    assert node.registration_token_expires_at is not None


# --------------------------------------------------------------------------- #
# the happy path: no human touches a fingerprint                             #
# --------------------------------------------------------------------------- #

def test_reconnect_auto_pairs_a_fresh_panel_created_node(env_runtime, fast_ref,
                                                         monkeypatch):
    service = fast_ref
    node, installer = _create(env_runtime, "onb_auto")
    calls = _pair_rig(monkeypatch, service, node_id="node-onb-auto")

    view = asyncio.run(service.reconnect(env_runtime, node.id))

    assert view.status == "connected"
    assert calls["token"] == installer.registration_token
    assert calls["converged"] == node.id
    row = _row(env_runtime, node.id)
    # the served certificate becomes the stored pin, so every later
    # automatic re-pair stays protected by the §1 H2 rule
    assert row.expected_certificate_fingerprint == FP
    assert row.certificate_fingerprint == FP
    # the token is burned everywhere the panel held it
    assert not row.registration_token_hash
    assert not row.registration_token_enc
    assert row.registration_token_expires_at is None


# --------------------------------------------------------------------------- #
# token lifecycle failures                                                    #
# --------------------------------------------------------------------------- #

def test_reconnect_refuses_an_expired_token_without_sending_it(
        env_runtime, fast_ref, monkeypatch):
    service = fast_ref
    from app.nodes.client import NodeClientError

    node, _installer = _create(env_runtime, "onb_expired")
    _set_expiry(env_runtime, node.id,
                _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=1))
    calls = _pair_rig(monkeypatch, service)

    async def forbidden_pair(*args, **kwargs):
        raise AssertionError("pair() must not run for an expired token")

    monkeypatch.setattr(service, "pair", forbidden_pair)

    with pytest.raises(NodeClientError) as excinfo:
        asyncio.run(service.reconnect(env_runtime, node.id))

    assert "expired" in str(excinfo.value).lower()
    assert "expired" in (_row(env_runtime, node.id).last_error or "").lower()
    assert "token" not in calls  # register was never attempted


def test_token_authorized_pair_rejects_a_wrong_token(env_runtime, fast_ref,
                                                     monkeypatch):
    service = fast_ref
    node, _installer = _create(env_runtime, "onb_wrong")

    def forbidden_fetch(*args, **kwargs):
        raise AssertionError("the node must not be contacted with a bad token")

    monkeypatch.setattr(service, "fetch_pinned_certificate", forbidden_fetch)

    with pytest.raises(ValueError):
        asyncio.run(service.pair(
            env_runtime, node.id, certificate_fingerprint=FP,
            registration_token="wrong-token-0123456789", token_authorized=True))


def test_a_token_minted_for_node_a_cannot_pair_node_b(env_runtime, fast_ref,
                                                      monkeypatch):
    service = fast_ref
    node_a, installer_a = _create(env_runtime, "onb_cross_a")
    node_b, _installer_b = _create(env_runtime, "onb_cross_b")

    def forbidden_fetch(*args, **kwargs):
        raise AssertionError("the node must not be contacted with a foreign token")

    monkeypatch.setattr(service, "fetch_pinned_certificate", forbidden_fetch)

    with pytest.raises(ValueError):
        asyncio.run(service.pair(
            env_runtime, node_b.id, certificate_fingerprint=FP,
            registration_token=installer_a.registration_token,
            token_authorized=True))


def test_a_consumed_token_cannot_pair_again(env_runtime, fast_ref, monkeypatch):
    service = fast_ref
    node, _installer = _create(env_runtime, "onb_reuse")
    _pair_rig(monkeypatch, service, node_id="node-onb-reuse")
    view = asyncio.run(service.reconnect(env_runtime, node.id))
    assert view.status == "connected"

    with pytest.raises(ValueError):
        asyncio.run(service.pair(
            env_runtime, node.id, certificate_fingerprint=FP,
            token_authorized=True))


def test_rotate_replaces_an_expired_token_and_reopens_the_window(
        env_runtime, fast_ref):
    service = fast_ref
    node, installer = _create(env_runtime, "onb_rotate")
    _set_expiry(env_runtime, node.id,
                _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=5))

    rotated = asyncio.run(service.installer_command(env_runtime, node.id,
                                                    rotate=True))

    assert rotated.registration_token
    assert rotated.registration_token != installer.registration_token
    row = _row(env_runtime, node.id)
    assert row.registration_token_hash == hashlib.sha256(
        rotated.registration_token.encode()).hexdigest()
    assert row.registration_token_expires_at > _dt.datetime.now(_dt.timezone.utc)


# --------------------------------------------------------------------------- #
# the panel-served bootstrap script                                           #
# --------------------------------------------------------------------------- #

def test_bootstrap_script_is_served_for_a_live_token_only(env_runtime, fast_ref,
                                                          monkeypatch):
    service = fast_ref
    node, installer = _create(env_runtime, "onb_boot")
    token = installer.registration_token

    script = asyncio.run(service.bootstrap_script(env_runtime, token))
    assert script is not None
    assert "install-node.sh" in script
    assert token in script
    assert "--panel-id" in script and node.name in script

    # an unknown token gets nothing
    assert asyncio.run(service.bootstrap_script(
        env_runtime, "no-such-token-0123456789")) is None

    # an expired token gets nothing
    _set_expiry(env_runtime, node.id,
                _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=1))
    assert asyncio.run(service.bootstrap_script(env_runtime, token)) is None

    # and once pairing burned the token, the link is dead too
    _set_expiry(env_runtime, node.id,
                _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(minutes=30))
    _pair_rig(monkeypatch, service, node_id="node-onb-boot")
    view = asyncio.run(service.reconnect(env_runtime, node.id))
    assert view.status == "connected"
    assert asyncio.run(service.bootstrap_script(env_runtime, token)) is None


# --------------------------------------------------------------------------- #
# authorisation: minting is a sudo act                                        #
# --------------------------------------------------------------------------- #

def _request():
    from starlette.requests import Request

    return Request({"type": "http", "method": "POST", "scheme": "http",
                    "server": ("panel.test", 8000), "path": "/api/zagros/nodes",
                    "headers": []})


def test_create_node_endpoint_refuses_a_non_sudo_admin(env_runtime, fast_ref,
                                                       monkeypatch):
    import app as _app_warm  # noqa: F401 — preseed the FastAPI singleton
    _app_warm.app  # noqa: B018
    from fastapi import HTTPException

    from app.nodes.models import NodeCreate
    from app.platform import admin_api
    from app.platform.routers import _current_admin

    _current_admin.set(SimpleNamespace(is_sudo=False, id=7, username="reseller"))
    try:
        with pytest.raises(HTTPException) as excinfo:
            asyncio.run(admin_api.nodes_create(
                NodeCreate(name="onb_forbidden", address="198.51.100.9"),
                _request(), runtime=env_runtime))
        assert excinfo.value.status_code == 403
    finally:
        _current_admin.set(None)

    # the node was not created as a side effect
    from app.persistence.models import NodeModel

    with env_runtime.session_factory() as session:
        assert session.query(NodeModel).filter(
            NodeModel.name == "onb_forbidden").first() is None


def test_create_node_endpoint_allows_sudo_and_audits(env_runtime, fast_ref):
    import app as _app_warm  # noqa: F401
    _app_warm.app  # noqa: B018

    from app.nodes.models import NodeCreate
    from app.platform import admin_api
    from app.platform.routers import _current_admin

    _current_admin.set(SimpleNamespace(is_sudo=True, id=1, username="root"))
    try:
        result = asyncio.run(admin_api.nodes_create(
            NodeCreate(name="onb_sudo_ok", address="198.51.100.10"),
            _request(), runtime=env_runtime))
    finally:
        _current_admin.set(None)

    assert result["node"]["status"] == "pending"
    assert result["installer"]["registration_token"]
    # the one-line bootstrap command rides along when a token exists
    bootstrap = result["installer"].get("bootstrap_command")
    assert bootstrap and "/node-bootstrap/" in bootstrap
    assert result["installer"]["registration_token"] in bootstrap

    from app.persistence.models import AuditLogModel

    with env_runtime.session_factory() as session:
        actions = {row.action for row in session.query(AuditLogModel).all()}
    assert "nodes.create" in actions


# --------------------------------------------------------------------------- #
# the fork's own agent build: generated paths never touch upstream          #
# --------------------------------------------------------------------------- #

def test_generated_command_installs_the_panels_pinned_agent(env_runtime,
                                                            fast_ref):
    """The classic command is panel-served end to end: installer, agent
    source, CLI and accounting agent all come from this panel's
    token-scoped asset URLs, and the image is the pinned fork build."""
    service = fast_ref
    from app.nodes.models import NodeCreate

    node, installer = asyncio.run(service.create_node(
        env_runtime,
        NodeCreate(name="onb_pinned", address="198.51.100.7",
                   port=62050, api_port=62051),
        base_url="https://panel.example"))
    token = installer.registration_token
    command = installer.command
    assert f"https://panel.example/node-bootstrap/{token}/install-node.sh" in command
    assert f"--agent-source-url https://panel.example/node-bootstrap/{token}/agent-source.tar.gz" in command
    assert f"--image {service.NODE_AGENT_IMAGE}" in command
    # the divergence this closes: no upstream fetch anywhere in the path
    assert "raw.githubusercontent.com" not in command
    assert "ghcr.io" not in command
    assert "ZagrosGM" not in command


def test_bootstrap_script_builds_the_pinned_agent_from_panel_source(
        env_runtime, fast_ref):
    service = fast_ref
    node, installer = _create(env_runtime, "onb_boot_pinned")
    token = installer.registration_token

    script = asyncio.run(service.bootstrap_script(
        env_runtime, token, base_url="https://panel.example"))
    assert script is not None
    assert 'ASSETS="$PANEL_BASE/node-bootstrap/' in script
    assert "https://panel.example" in script
    assert "--agent-source-url" in script
    assert f"--image {service.NODE_AGENT_IMAGE}" in script
    assert "raw.githubusercontent.com" not in script
    assert "ghcr.io" not in script


def test_bootstrap_assets_are_served_for_a_live_token_only(env_runtime,
                                                           fast_ref):
    service = fast_ref
    node, installer = _create(env_runtime, "onb_assets")
    token = installer.registration_token

    for kind in ("installer", "cli", "accounting", "source"):
        result = asyncio.run(service.bootstrap_asset(env_runtime, token, kind))
        assert result is not None, kind
        content, _media = result
        assert content == service._asset_bytes(kind)

    installer_bytes, _ = asyncio.run(
        service.bootstrap_asset(env_runtime, token, "installer"))
    text = installer_bytes.decode("utf-8")
    assert service.NODE_AGENT_IMAGE in text
    assert "ghcr.io/zagrosgm" not in text
    assert "--agent-source-url" in text

    # an unknown token gets nothing, on any asset
    for kind in ("installer", "source"):
        assert asyncio.run(service.bootstrap_asset(
            env_runtime, "no-such-token-0123456789", kind)) is None

    # an expired token gets nothing
    _set_expiry(env_runtime, node.id,
                _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=1))
    assert asyncio.run(service.bootstrap_asset(
        env_runtime, token, "installer")) is None


def test_pinned_agent_assets_match_their_manifest(env_runtime, fast_ref):
    """The pin is one fact in three places — service constants, the
    MANIFEST, and the installer asset — and the tests keep them agreeing."""
    import hashlib as _hl

    service = fast_ref
    assets = service.NODE_ASSETS_DIR
    manifest = (assets / "MANIFEST.md").read_text(encoding="utf-8")
    assert service.NODE_AGENT_COMMIT in manifest
    assert service.NODE_AGENT_IMAGE.endswith(service.NODE_AGENT_COMMIT[:7])
    for kind, (filename, _media) in service.NODE_ASSETS.items():
        digest = _hl.sha256((assets / filename).read_bytes()).hexdigest()
        assert digest in manifest, f"{filename} hash drifted from MANIFEST.md"
    # the source tarball really is a buildable agent tree
    import io
    import tarfile

    with tarfile.open(assets / "zagros-node-source.tar.gz", "r:gz") as tar:
        names = tar.getnames()
    assert "Dockerfile" in names
    assert any(name.startswith("node_agent/") for name in names)


def test_pinned_agent_source_carries_the_awg_wireguard_driver(env_runtime, fast_ref):
    """The panel-served agent source must carry the AWG-capable WireGuard
    driver (closure ITEM 4): before the vendor sync at a26b7af the tree
    had no LocalAmneziaWgBackend, so AWG inbounds could not be pushed to
    remote nodes. The tarball's vendored driver + node Dockerfile (which
    bakes the pinned AWG tooling) are asserted, not trusted."""
    import io
    import tarfile

    assets = fast_ref.NODE_ASSETS_DIR
    with tarfile.open(assets / "zagros-node-source.tar.gz", "r:gz") as tar:
        backend = tar.extractfile(
            "vendor/zagros/app/cores/drivers/wireguard/backend.py").read().decode()
        wgtool = tar.extractfile(
            "vendor/zagros/app/cores/drivers/wireguard/wgtool.py").read().decode()
        dockerfile = tar.extractfile("Dockerfile").read().decode()
    assert "LocalAmneziaWgBackend" in backend
    assert "_image_route_present" in backend
    assert "AwgParams" in wgtool
    assert "amneziawg-manifest.json" in dockerfile
    assert "/usr/local/bin/amneziawg-go" in dockerfile
