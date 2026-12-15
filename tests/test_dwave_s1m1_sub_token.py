"""Bug hunt §1 M1 (remainder) + §4 L2: the legacy subscription token
carried a 10-char (60-bit) truncated plain-SHA256 signature compared
with `==`. New tokens are minted with a FULL-LENGTH HMAC-SHA256
signature; verification accepts both formats (already-issued links
keep working until revoked) and compares with hmac.compare_digest.
The bare `except:` in parsing becomes a logged, typed catch.

Deviation, recorded: the report also asked for a maximum token age.
Block B (seam §2.11) deliberately made legacy tokens byte-stable —
serializers re-serve the token pinned at the user's stored issuance
instant — so a hard age cap would invalidate the very tokens the
panel itself serves. Revocation (sub_revoked_at) and the key-token
format are the live mitigations; the signature hardening lands here.
"""
import time
from base64 import b64encode
from hashlib import sha256

import pytest

from app.utils import jwt as jwt_mod

SECRET = "<redacted>"


@pytest.fixture(autouse=True)
def _secret(monkeypatch):
    monkeypatch.setattr(jwt_mod, "get_secret_key", lambda: SECRET)
    monkeypatch.setattr(jwt_mod, "_imported_sub_secrets", lambda: ())


def _old_format_token(username: str, issued: int) -> str:
    data = f"{username},{issued}"
    data_b64 = b64encode(data.encode(), altchars=b"-_").decode().rstrip("=")
    sig = b64encode(sha256((data_b64 + SECRET).encode()).digest(),
                    altchars=b"-_").decode()[:10]
    return data_b64 + sig


def test_new_token_round_trips_and_is_full_length_hmac():
    token = jwt_mod.create_subscription_token("alice", issued_at=1700000000)
    payload = jwt_mod.get_subscription_payload(token)
    assert payload is not None
    assert payload["username"] == "alice"
    # full-length HMAC-SHA256 b64 signature = 43 chars
    data = "alice,1700000000"
    data_b64 = b64encode(data.encode(), altchars=b"-_").decode().rstrip("=")
    assert token.startswith(data_b64)
    assert len(token) - len(data_b64) == 43


def test_tampered_new_token_rejected():
    token = jwt_mod.create_subscription_token("alice", issued_at=1700000000)
    forged = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert jwt_mod.get_subscription_payload(forged) is None
    # swapping the username segment under a valid signature fails too
    other = jwt_mod.create_subscription_token("bob", issued_at=1700000000)
    data_b64 = b64encode(b"alice,1700000000", altchars=b"-_").decode().rstrip("=")
    assert jwt_mod.get_subscription_payload(data_b64 + other[len(other) - 43:]) is None


def test_old_format_token_still_verifies():
    token = _old_format_token("carol", 1700000000)
    payload = jwt_mod.get_subscription_payload(token)
    assert payload is not None and payload["username"] == "carol"


def test_old_format_wrong_signature_rejected():
    token = _old_format_token("carol", 1700000000)
    forged = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert jwt_mod.get_subscription_payload(forged) is None


def test_fresh_issuance_default_still_works():
    token = jwt_mod.create_subscription_token("dave")
    payload = jwt_mod.get_subscription_payload(token)
    assert payload is not None and payload["username"] == "dave"
    assert abs(payload["created_at"].timestamp() - time.time()) < 120
