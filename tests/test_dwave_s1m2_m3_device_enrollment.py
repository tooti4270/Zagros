"""Bug hunt §1 M2 + M3:

M2: device-enrollment's _digest() HMAC key came from the decouple
``config`` module — whose ZAGROS_SECRET_KEY defaults to "" — so in
the default deployment the "secret" key was the EMPTY string (publicly
known; HWIDs dictionary-attackable from a leaked DB), and it ignored
the runtime's validated master secret entirely. The digest key must
be derived from the runtime's master secret and enrollment must fail
closed without it. Rows written under the legacy key are migrated
lazily on first match.

M3: GET /sub/file/{token}/{core_id}/{tag} served the actual profile
with NO device-enrollment check, while the portal page enforced it —
the device limit was bypassable by direct file download.
"""
import asyncio
import hashlib
import hmac
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.persistence.cipher import derive_key  # noqa: E402
from app.persistence.models import SubscriptionDeviceModel, UserModel  # noqa: E402
from app.platform import device_enrollment  # noqa: E402
from app.platform.runtime import PlatformRuntime  # noqa: E402

SECRET = "dwave-m2-fixture-master-key"


def _runtime(tmp_path) -> PlatformRuntime:
    rt = PlatformRuntime(
        database_url=f"sqlite:///{tmp_path / 'platform.db'}",
        master_secret=SECRET,
    )
    from app.persistence.base import Base

    Base.metadata.create_all(rt.session_factory.kw["bind"])
    with rt.session_factory() as s:
        s.add(UserModel(id=1, username="alice", status="active", device_limit=2))
        s.commit()
    return rt


def _stored_hashes(rt) -> list[str]:
    with rt.session_factory() as s:
        return [r.device_hash for r in s.query(SubscriptionDeviceModel).all()]


def test_digest_uses_runtime_derived_key_not_empty_key(tmp_path):
    rt = _runtime(tmp_path)
    asyncio.run(device_enrollment.enforce(rt, 1, {"x-device-id": "device-serial-001"}, "app/1"))
    (stored,) = _stored_hashes(rt)
    key = derive_key(SECRET, info=b"zagros/subscription-device-digest/v1")
    expected = hmac.new(key, b"subscription-device\0device-serial-001",
                        hashlib.sha256).hexdigest()
    empty_key = hmac.new(b"", b"subscription-device\0device-serial-001",
                         hashlib.sha256).hexdigest()
    assert stored == expected
    assert stored != empty_key


def test_enrollment_fails_closed_without_runtime_key(tmp_path):
    rt = _runtime(tmp_path)
    del rt.device_digest_key  # a runtime that never validated a secret
    try:
        asyncio.run(device_enrollment.enforce(
            rt, 1, {"x-device-id": "device-serial-001"}, "app/1"))
        raise AssertionError("enrollment must fail closed without a key")
    except device_enrollment.DeviceEnrollmentError:
        pass


def test_legacy_row_is_recognized_and_migrated(tmp_path):
    rt = _runtime(tmp_path)
    # a row written by the OLD code (config-derived key; in the test
    # environment that is the empty-string key)
    import config

    legacy_secret = str(getattr(config, "ZAGROS_SECRET_KEY", "zagros-device-id"))
    legacy = hmac.new(legacy_secret.encode(),
                      b"subscription-device\0device-serial-001",
                      hashlib.sha256).hexdigest()
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    with rt.session_factory() as s:
        s.add(SubscriptionDeviceModel(
            user_id=1, device_hash=legacy, device_hint="devi…0001",
            first_seen=now, last_seen=now))
        s.commit()
    result = asyncio.run(device_enrollment.enforce(
        rt, 1, {"x-device-id": "device-serial-001"}, "app/1"))
    assert result["enrolled"] is False  # recognized, not a new device
    (stored,) = _stored_hashes(rt)
    assert stored != legacy  # upgraded to the runtime-derived key


def test_file_download_enforces_device_enrollment():
    source = (ROOT / "app/platform/routers.py").read_text()
    start = source.index("async def subscription_file_download")
    body = source[start:start + 2600]
    assert "from app.platform.device_enrollment import" in body \
        and "await enforce(" in body, (
            "subscription_file_download must enforce device enrollment "
            "exactly like _serve_subscription (§1 M3)")
