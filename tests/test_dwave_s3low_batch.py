"""Bug hunt §3 Low batch: L1, L4, L5, L6 (L2/L3 are node-agent side).

L1 — MTProto metrics: split user_octets_from/_to were max()ed, not
     summed, when the daemon exports no aggregate series.
L4 — sing-box: identities containing ">>>" are unparseable in stats
     names (silently dropped); duplicate userpass usernames fold two
     users' counters onto one account. Both refused at render /
     provision time now.
L5 — SSH SFTP accounting: per-event cap tightened from 2^50 to a
     plausible 2^40 (attribution stays kernel-verified, self-only).
L6 — cert/key writes in the sing-box, xray and wireguard drivers
     are atomic (tmp + os.replace), never in-place truncations.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

import pytest  # noqa: E402

from app.cores.drivers.mtproto.driver import MTProtoProxyDriver  # noqa: E402
from app.cores.drivers.singbox.driver import SingBoxDriver  # noqa: E402
from app.cores.exceptions import CoreError  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402


class _MTBackend:
    def __init__(self, text):
        self._text = text

    def fetch_prometheus_metrics(self):
        return self._text


def _mt_driver(text):
    driver = MTProtoProxyDriver.__new__(MTProtoProxyDriver)
    driver._backend = _MTBackend(text)
    return driver


def test_mtproto_split_counters_are_summed_without_aggregate():
    driver = _mt_driver(
        'mtprotoproxy_user_octets_from{user="alice"} 300\n'
        'mtprotoproxy_user_octets_to{user="alice"} 700\n'
        'mtprotoproxy_user_connects_curr{user="alice"} 2\n')
    octets, live = driver._parse_metrics()
    assert octets["alice"] == 1000
    assert live["alice"] == 2


def test_mtproto_aggregate_still_wins_over_split():
    driver = _mt_driver(
        'mtprotoproxy_user_octets{user="alice"} 5000\n'
        'mtprotoproxy_user_octets_from{user="alice"} 300\n'
        'mtprotoproxy_user_octets_to{user="alice"} 700\n')
    octets, _ = driver._parse_metrics()
    assert octets["alice"] == 5000


def _account(account_id, protocol, **settings):
    return UserAccount(user_id=1, username="u", account_id=account_id,
                       protocol=protocol, enabled=True, settings=settings)


def test_singbox_identity_with_separator_is_refused():
    with pytest.raises(CoreError):
        SingBoxDriver._user_entry(_account("1.bad>>>id", "vless", id="x"))
    with pytest.raises(CoreError):
        SingBoxDriver._user_entry(_account(
            "1.ok", "socks", username="bad>>>name", password="p"))


def test_singbox_duplicate_userpass_username_is_refused():
    driver = SingBoxDriver.__new__(SingBoxDriver)
    a = _account("1.alice", "socks", username="shared", password="p")
    b = _account("2.bob", "socks", username="shared", password="p")
    with pytest.raises(CoreError):
        driver._check_userpass_aliases([a, b])
    driver._check_userpass_aliases([a])  # alone is fine


def test_ssh_sftp_event_cap_is_plausible():
    source = (ROOT / "app/cores/drivers/ssh/backend.py").read_text()
    region = source[source.index("def _sftp_collect"):][:3000]
    assert "1 << 40" in region
    assert "1 << 50" not in region


def test_cert_writes_are_atomic_in_all_three_drivers():
    for rel in ("app/cores/drivers/singbox/driver.py",
                "app/cores/drivers/xray/driver.py",
                "app/cores/drivers/wireguard/driver.py"):
        source = (ROOT / rel).read_text()
        assert 'open(path, "w", encoding="utf-8")' not in source, rel
        assert "os.replace(_tmp, path)" in source, rel
