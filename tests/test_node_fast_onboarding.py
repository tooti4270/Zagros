"""One-command fast node add: prebuilt pinned image + live fa pairing.

The generated command must load the panel-served PREBUILT agent image
(SHA-256 pinned, docker load — no compile on the node) and keep the
pinned source build as automatic fallback. Pairing status must explain
itself in plain Persian with the firewall ports named.
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_HAS = all(importlib.util.find_spec(m) for m in ("sqlalchemy", "fastapi"))
pytestmark = pytest.mark.skipif(not _HAS, reason="full panel requirements not installed")


@pytest.fixture(scope="module")
def env_runtime(tmp_path_factory):
    db = tmp_path_factory.mktemp("node-fast") / "zagros.db"
    env = {**os.environ,
           "ZAGROS_DATABASE_URL": f"sqlite:///{db}",
           "SQLALCHEMY_DATABASE_URL": f"sqlite:///{db}",
           "ZAGROS_SECRET_KEY": "node-fast-test-key-0123456789",
           "ZAGROS_ALEMBIC_INI": str(ROOT / "alembic.ini")}
    r = subprocess.run([sys.executable, "-m", "alembic", "-c",
                        str(ROOT / "alembic.ini"), "upgrade", "head"],
                       cwd=ROOT, env=env, capture_output=True, text=True,
                       timeout=300, check=False)
    assert r.returncode == 0, r.stderr
    with pytest.MonkeyPatch.context() as mp:
        for k, v in env.items():
            mp.setenv(k, v)
        from app.platform.runtime import PlatformRuntime
        rt = PlatformRuntime.from_env()
        rt.verify_schema()
    return rt


def _create(runtime, name, port=62050, api_port=62051):
    from app.nodes import service
    from app.nodes.models import NodeCreate
    return asyncio.run(service.create_node(runtime, NodeCreate(
        name=name, address="198.51.100.9", port=port, api_port=api_port),
        base_url="https://panel.example"))


def test_command_loads_prebuilt_image_with_source_fallback(env_runtime):
    from app.nodes import service
    assert service._prebuilt_image_path() is not None, "prebuilt image not baked in"
    node, installer = _create(env_runtime, "fast_cmd")
    token = installer.registration_token
    cmd = installer.command
    assert f"--agent-image-url https://panel.example/node-bootstrap/{token}/agent-image.tar.gz" in cmd
    assert f"--agent-image-sha256 {service.NODE_AGENT_IMAGE_SHA256}" in cmd
    # automatic fallback stays in the same one command
    assert "--agent-source-url" in cmd and "agent-source.tar.gz" in cmd
    assert installer.prebuilt_image is True
    assert installer.agent_image == service.NODE_AGENT_IMAGE
    assert installer.firewall_ports == [62050, 62051]
    notes = "\n".join(installer.notes)
    assert "فایروال" in notes and "62050" in notes and "62051" in notes
    assert "ghcr.io" not in cmd and "raw.githubusercontent.com" not in cmd
    script = asyncio.run(service.bootstrap_script(
        env_runtime, token, base_url="https://panel.example"))
    assert "--agent-image-url" in script and "agent-image.tar.gz" in script
    assert service.NODE_AGENT_IMAGE_SHA256 in script
    assert "--agent-source-url" in script  # fallback rides along


def test_prebuilt_image_sha_pin_matches_file_and_manifest():
    from app.nodes import service
    path = service.NODE_ASSETS_DIR / service.NODE_AGENT_IMAGE_FILE
    assert path.is_file() and path.stat().st_size > 10_000_000
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == service.NODE_AGENT_IMAGE_SHA256
    manifest = (service.NODE_ASSETS_DIR / "MANIFEST.md").read_text(encoding="utf-8")
    assert digest in manifest and service.NODE_AGENT_IMAGE_FILE in manifest


def test_bootstrap_image_live_token_only(env_runtime):
    from app.nodes import service
    node, installer = _create(env_runtime, "fast_img")
    token = installer.registration_token
    path = asyncio.run(service.bootstrap_image(env_runtime, token))
    assert path is not None and path.name == service.NODE_AGENT_IMAGE_FILE
    assert asyncio.run(service.bootstrap_image(
        env_runtime, "no-such-token-0123456789")) is None


def test_installer_fast_path_idempotent_and_fa():
    from app.nodes import service
    text = (service.NODE_ASSETS_DIR / "install-node.sh").read_text(encoding="utf-8")
    assert "docker load" in text and "sha256sum -c" in text
    assert "--agent-image-url" in text and "--agent-image-sha256" in text
    # checksum/download failure falls back to source, never dead-ends
    assert "خودش از سورس می‌سازد" in text
    # idempotent re-run: present image is reused, host firewall opened
    assert "از قبل روی این سرور هست" in text
    assert "ufw allow" in text and "firewall-cmd" in text
    assert "فایروال پنل ابری" in text
    assert "--retry 5" in text  # downloads retry instead of dying once
    assert service.NODE_AGENT_IMAGE in text


def test_pairing_status_plain_persian(env_runtime, monkeypatch):
    from app.nodes import service
    node, installer = _create(env_runtime, "fast_status", 62150, 62151)

    async def unreachable(runtime, nid, timeout=8.0):
        return service.Discovery(reachable=False,
                                 error="connect timed out")
    monkeypatch.setattr(service, "discover", unreachable)
    st = asyncio.run(service.pairing_status(env_runtime, node.id))
    assert st.stage == "waiting_install" and not st.reachable
    assert st.firewall_ports == [62150, 62151]
    assert "فایروال" in st.hint_fa and "62150" in st.hint_fa

    async def up(runtime, nid, timeout=8.0):
        return service.Discovery(reachable=True, node_id="n1",
                                 agent_version="9.9", pending_token=True,
                                 certificate_sha256="a" * 64)
    monkeypatch.setattr(service, "discover", up)
    st = asyncio.run(service.pairing_status(env_runtime, node.id))
    assert st.stage == "agent_up" and st.reachable
    assert "بالا آمد" in st.message_fa

    async def not_waiting(runtime, nid, timeout=8.0):
        return service.Discovery(reachable=True, node_id="n1",
                                 pending_token=False,
                                 certificate_sha256="a" * 64)
    monkeypatch.setattr(service, "discover", not_waiting)
    st = asyncio.run(service.pairing_status(env_runtime, node.id))
    assert st.stage == "not_waiting" and "توکن جدید" in st.hint_fa


def test_pairing_status_expired_and_fa_reasons(env_runtime):
    from app.nodes import service
    from app.persistence.models import NodeModel
    node, installer = _create(env_runtime, "fast_expired")
    with env_runtime.session_factory() as session:
        row = session.get(NodeModel, node.id)
        row.registration_token_expires_at = (
            _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=1))
        session.commit()
    st = asyncio.run(service.pairing_status(env_runtime, node.id))
    assert st.stage == "token_expired" and "تمام شده" in st.message_fa
    for raw, needle in [
            ("connection refused", "فایروال"),
            ("token has expired", "تمام شده"),
            ("different certificate", "گواهی"),
            ("getaddrinfo failed", "DNS"),
            ("401 unauthorized", "توکن جدید")]:
        msg, hint = service._fa_reason(raw, port=62050, api_port=62051)
        assert needle in (msg + hint), raw


def test_sweep_is_fast_for_pending_nodes():
    from app.jobs import node_reconnect
    assert node_reconnect._SWEEP_SECONDS <= 15
