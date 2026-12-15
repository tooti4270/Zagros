"""Bug hunt §4 M3 + M8 + M9 — LegacyImportService.apply:

M3: re-running an import unconditionally overwrote live usage
counters with the stale snapshot (users regained spent quota).
Counters may only ever RISE to the imported value (max()).
M8: the host-matching fallback adopted candidates[0] when no
candidate matched the inbound tag, silently rewriting an unrelated
host's port/sni/path. No match must insert a NEW row.
M9: an admin whose source hash was not bcrypt (and who had no
generated password) was created with an EMPTY password hash. Such
admins are now skipped and reported, never created.
"""
from __future__ import annotations

import sys
import tempfile
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

from app.persistence import create_schema, create_session_factory  # noqa: E402
from app.persistence.cipher import SecretsCipher  # noqa: E402
from app.persistence.migration import (  # noqa: E402
    LegacyImportService,
    MigrationPlan,
)
from app.persistence.models import (  # noqa: E402
    AdminModel,
    CoreHostModel,
    UserUsageModel,
)
from app.persistence.repositories import UserRepository  # noqa: E402


def _service():
    path = Path(tempfile.mkdtemp(prefix="zgmig-")) / "zagros.db"
    sf = create_session_factory("sqlite:" + "//" + "/" + str(path))
    create_schema(sf)
    repo = UserRepository(
        sf, SecretsCipher.from_master_secret("migration-test-key-32bytes!"))
    return sf, LegacyImportService(sf, repo, repo._cipher)


def _user_plan(used: int) -> MigrationPlan:
    return MigrationPlan(
        users=[{"username": "alice", "status": "active",
                "data_limit_bytes": 10_000, "expire_at": None,
                "note": "", "created_at": None}],
        usage=[{"username": "alice", "used_bytes": used}],
    )


def test_m3_reimport_never_lowers_live_usage():
    sf, service = _service()
    service.apply(_user_plan(1000))
    with sf() as s:  # the panel is live now; usage grew past the snapshot
        row = s.query(UserUsageModel).one()
        row.downlink_bytes = 5000
        s.commit()
    service.apply(_user_plan(1000))  # stale re-import
    with sf() as s:
        assert s.query(UserUsageModel).one().downlink_bytes == 5000
    service.apply(_user_plan(7000))  # a NEWER snapshot may raise it
    with sf() as s:
        assert s.query(UserUsageModel).one().downlink_bytes == 7000


def _host(tag: str, sni: str) -> dict:
    return {"core_id": "xray", "remark": "R", "address": "a.example",
            "port": 443, "sni": sni, "host_header": "", "path": "/",
            "security": "tls", "alpn": "", "fingerprint": "",
            "inbound_tag": tag, "extras": {"inbound_tag": tag}}


def test_m8_unmatched_host_inserts_instead_of_overwriting():
    sf, service = _service()
    service.apply(MigrationPlan(hosts=[_host("tag-A", "sni-a")]))
    service.apply(MigrationPlan(hosts=[_host("tag-B", "sni-b")]))
    with sf() as s:
        hosts = s.query(CoreHostModel).all()
        assert len(hosts) == 2, "second host overwrote the first"
        by_tag = {(h.extras or {}).get("inbound_tag"): h for h in hosts}
        assert by_tag["tag-A"].sni == "sni-a"
        assert by_tag["tag-B"].sni == "sni-b"


def test_m9_unverifiable_admin_hash_is_skipped_not_emptied():
    sf, service = _service()
    plan = MigrationPlan(admins=[
        {"username": "badhash", "password_hash": "sha256$deadbeef",
         "is_sudo": False, "telegram_id": None},
        {"username": "goodhash",
         "password_hash": "$2b$12$abcdefghijklmnopqrstuuVzvkvqOSzKvqOSzKvqOSzK",
         "is_sudo": False, "telegram_id": None},
        {"username": "genpw", "password_hash": "whatever",
         "generated_password": "TempPass123!", "is_sudo": False,
         "telegram_id": None},
    ])
    report = service.apply(plan)
    with sf() as s:
        admins = {a.username: a for a in s.query(AdminModel).all()}
    assert "badhash" not in admins, "admin created with an empty hash"
    assert any("badhash" in entry
               for entry in list(report.skipped) + list(report.warnings))
    assert admins["goodhash"].password_hash.startswith("$2b$")
    assert admins["genpw"].password_hash.startswith("$2")
