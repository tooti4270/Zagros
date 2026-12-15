"""Bug hunt §1 L1 + L2.

L1: get_client_ip trusted X-Forwarded-For unconditionally — anyone
could spoof the IP in login reports / the notify whitelist. Only the
transport peer counts now.

L2: node request signatures covered the path but NOT the query
string, leaving query params (wait/tail/limit…) unauthenticated. The
panel now signs the full path+query; the node agent verifies the
same string (mirrored in the node repo).
"""
from __future__ import annotations

import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401
from app import app as _fastapi_warm  # noqa: E402,F401  (build the app before
# importing routers directly — avoids the lazy-build circular import)

import pytest  # noqa: E402

from app.nodes.client import ZagrosNodeClient as NodeClient  # noqa: E402
from app.nodes.signing import signature, verify_signature  # noqa: E402
from app.routers.admin import get_client_ip  # noqa: E402

KEY = b"dwave-l2-fixture-key"


def test_client_ip_ignores_spoofed_forwarded_for():
    request = types.SimpleNamespace(
        headers={"X-Forwarded-For": "1.2.3.4, 5.6.7.8"},
        client=types.SimpleNamespace(host="9.9.9.9"))
    assert get_client_ip(request) == "9.9.9.9"


class _Response:
    status_code = 200
    text = "{}"

    def json(self):
        return {"ok": True}


class _Session:
    def __init__(self):
        self.captured = None

    def request(self, method, url, data=None, headers=None, verify=None,
                timeout=None):
        self.captured = (method, url, headers)
        return _Response()


def test_client_signs_the_query_string_too():
    client = NodeClient("127.0.0.1", 23889, "node-1", KEY, "pem")
    session = _Session()
    client._session = lambda: session
    client._request("GET", "/v1/logs?tail=5&wait=1")
    _method, _url, headers = session.captured
    # verifies ONLY against the full path+query target
    verify_signature(KEY, headers["X-Zagros-Signature"], "GET",
                     "/v1/logs?tail=5&wait=1", headers["X-Zagros-Timestamp"],
                     headers["X-Zagros-Nonce"], b"")
    with pytest.raises(ValueError):
        verify_signature(KEY, headers["X-Zagros-Signature"], "GET",
                         "/v1/logs", headers["X-Zagros-Timestamp"],
                         headers["X-Zagros-Nonce"], b"")
    # and a tampered query fails too
    with pytest.raises(ValueError):
        verify_signature(KEY, headers["X-Zagros-Signature"], "GET",
                         "/v1/logs?tail=9999&wait=1",
                         headers["X-Zagros-Timestamp"],
                         headers["X-Zagros-Nonce"], b"")


def test_signature_roundtrip_with_query():
    sig = signature(KEY, "POST", "/v1/cores/x/restart?force=1", "1700000000",
                    "nonce-1", b"{}")
    verify_signature(KEY, sig, "POST", "/v1/cores/x/restart?force=1",
                     "1700000000", "nonce-1", b"{}")
