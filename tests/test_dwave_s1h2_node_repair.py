"""Bug hunt §1 H2: automatic node re-pairing was trust-on-first-use.

reconnect() took the certificate fingerprint from the node's own
unauthenticated info port and handed it to pair() as if operator-verified
— a rogue/MITM endpoint at the node's address could get itself paired
and receive the one-time registration token plus all user credentials.

The fix: reconnect may only register when an operator-confirmed
fingerprint is stored on the row (recorded by the manual pair flow) and
the node still serves that exact certificate. Otherwise it refuses and
never sends the token.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_NEED = ("sqlalchemy", "fastapi")
_HAS = all(importlib.util.find_spec(m) for m in _NEED)
pytestmark = pytest.mark.skipif(not _HAS, reason="full panel requirements not installed")


def _migrate(env: dict[str, str]) -> None:
    r = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"),
         "upgrade", "head"], cwd=ROOT, env=env,
        capture_output=True, text=True, timeout=300, check=False)
    assert r.returncode == 0, f"alembic upgrade failed:\n{r.stderr}"


@pytest.fixture(scope="module")
def env_runtime(tmp_path_factory):
    db = tmp_path_factory.mktemp("node-repair") / "zagros.db"
    env = {
        **os.environ,
        "ZAGROS_DATABASE_URL": f"sqlite:///{db}",
        "SQLALCHEMY_DATABASE_URL": f"sqlite:///{db}",
        "ZAGROS_SECRET_KEY": "node-repair-test-key-0123456789abc",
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


def _node(runtime, name, *, expected=None):
    from app.persistence.models import NodeModel

    with runtime.session_factory() as session:
        session.merge(NodeModel(
            name=name, address="198.51.100.7", port=62050, api_port=62051,
            status="pending", agent_type="zagros_native",
            panel_id=f"panel-test-{name}",
            expected_certificate_fingerprint=expected))
        session.commit()
        row = session.query(NodeModel).filter(NodeModel.name == name).one()
        return int(row.id)


def _row(runtime, node_id):
    from app.persistence.models import NodeModel

    with runtime.session_factory() as session:
        row = session.get(NodeModel, node_id)
        session.expunge(row)
        return row


def _rig(monkeypatch, service, *, discovered_fingerprint):
    """Fake discovery + a pair() that records whether it was ever called."""
    calls = {}

    async def fake_discover(runtime, nid):
        return service.Discovery(reachable=True, node_id="node-abc",
                                 certificate_sha256=discovered_fingerprint,
                                 pending_token=True, registered=False)

    async def fake_pair(runtime, nid, **kwargs):
        calls.update(kwargs)
        raise AssertionError("pair() must not be reached in this scenario")

    async def fake_converge(runtime, nid, core_ids=None):
        calls["converged"] = nid

    monkeypatch.setattr(service, "discover", fake_discover)
    monkeypatch.setattr(service, "pair", fake_pair)
    monkeypatch.setattr(service, "converge_node", fake_converge)
    return calls


def test_reconnect_refuses_without_operator_confirmed_fingerprint(env_runtime, monkeypatch):
    from app.nodes import service
    from app.nodes.client import NodeClientError

    rt = env_runtime
    node_id = _node(rt, "h2_unconfirmed")
    calls = _rig(monkeypatch, service, discovered_fingerprint="a" * 64)

    with pytest.raises(NodeClientError) as excinfo:
        asyncio.run(service.reconnect(rt, node_id))

    assert calls == {}, "pair() was called — the token would have been sent"
    assert "confirm" in str(excinfo.value).lower()
    assert "confirm" in (_row(rt, node_id).last_error or "").lower()


def test_reconnect_refuses_when_node_serves_a_different_certificate(env_runtime, monkeypatch):
    from app.nodes import service
    from app.nodes.client import NodeClientError

    rt = env_runtime
    node_id = _node(rt, "h2_mismatch", expected="e" * 64)
    calls = _rig(monkeypatch, service, discovered_fingerprint="a" * 64)

    with pytest.raises(NodeClientError) as excinfo:
        asyncio.run(service.reconnect(rt, node_id))

    assert calls == {}, "pair() was called despite the fingerprint mismatch"
    assert "different" in str(excinfo.value).lower()


def test_reconnect_pairs_with_the_stored_pin_when_it_matches(env_runtime, monkeypatch):
    from app.nodes import service

    rt = env_runtime
    node_id = _node(rt, "h2_confirmed", expected="a" * 64)
    calls = {}

    async def fake_discover(runtime, nid):
        return service.Discovery(reachable=True, node_id="node-abc",
                                 certificate_sha256="a" * 64,
                                 pending_token=True, registered=False)

    async def fake_pair(runtime, nid, *, certificate_fingerprint, **kwargs):
        calls["fingerprint"] = certificate_fingerprint
        from app.persistence.models import NodeModel

        with runtime.session_factory() as session:
            current = session.get(NodeModel, nid)
            current.status = "connected"
            session.commit()
            session.refresh(current)
            session.expunge(current)
            return service._view(current)

    async def fake_converge(runtime, nid, core_ids=None):
        calls["converged"] = nid

    monkeypatch.setattr(service, "discover", fake_discover)
    monkeypatch.setattr(service, "pair", fake_pair)
    monkeypatch.setattr(service, "converge_node", fake_converge)

    view = asyncio.run(service.reconnect(rt, node_id))

    assert view.status == "connected"
    # the pin used is the stored operator-confirmed one
    assert calls["fingerprint"] == "a" * 64
    assert calls["converged"] == node_id


def test_manual_pair_records_the_operator_confirmed_fingerprint(env_runtime, monkeypatch):
    """pair() with operator_confirmed=True (the manual endpoint) stores
    the pin as the expectation future reconnects check against."""
    from app.nodes import service

    rt = env_runtime
    token = "tok-0123456789abcdefghij"
    node_id = _node(rt, "h2_manual_pair")
    with rt.session_factory() as session:
        from app.persistence.models import NodeModel

        row = session.get(NodeModel, node_id)
        row.registration_token_hash = hashlib.sha256(token.encode()).hexdigest()
        row.registration_token_enc = rt.cipher.encrypt_json(
            {"registration_token": token}, aad="node-token:pending:h2_manual_pair")
        session.commit()

    sent = {}

    class FakeRegistrationClient:
        def __init__(self, *args, **kwargs):
            pass

        def register(self, panel_id, offered):
            sent["token"] = offered
            return {"node_id": "node-abc",
                    "signing_key": base64.b64encode(b"\x03" * 32).decode("ascii")}

    monkeypatch.setattr(service, "fetch_pinned_certificate",
                        lambda address, port, fingerprint: ("CERT", fingerprint))
    monkeypatch.setattr(service, "ZagrosNodeClient", FakeRegistrationClient)

    view = asyncio.run(service.pair(
        rt, node_id, certificate_fingerprint="f" * 64, operator_confirmed=True))

    assert view.status == "connected"
    assert _row(rt, node_id).expected_certificate_fingerprint == "f" * 64
