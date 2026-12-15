"""Admin two-factor (TOTP) + API keys — Rebecca-parity item 3.

Security contract:
* TOTP secrets are AES-256-GCM encrypted at rest; the key is derived
  from the panel JWT secret (same trust root as session signing), so a
  database dump alone does not reveal enrolment secrets.
* Recovery codes and API keys are stored only as hashes (salted for
  recovery codes, plain SHA-256 for the high-entropy API key).
* Plaintext secrets are returned exactly once (enrolment / key
  creation / recovery regeneration) and are never logged.
* TOTP verification is replay-proof (monotonic counter) and the login
  endpoint rate-limits failures through the existing login throttle.
* Enforcement is OFF by default: nothing here locks an existing admin
  out until a sudo admin explicitly requires TOTP (per-admin or
  panel-wide), and even then the admin can sign in and enrol — only
  the rest of the panel waits.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from datetime import datetime, timedelta
from urllib.parse import quote

ISSUER = "Zagros"
API_KEY_PREFIX = "zgk_"
VALID_SCOPES = ("read", "write", "sudo")
GLOBAL_REQUIRE_KEY = "require_totp_all"
RECOVERY_CODE_COUNT = 8


# --------------------------------------------------------------------- #
# TOTP primitives (RFC 6238, SHA-1, 6 digits, 30s — authenticator std)
# --------------------------------------------------------------------- #
def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def totp_uri(username: str, secret: str) -> str:
    label = quote(f"{ISSUER}:{username}", safe="")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={ISSUER}"
            "&algorithm=SHA1&digits=6&period=30")


def _hotp(secret: str, counter: int) -> str:
    pad = "=" * (-len(secret) % 8)
    key = base64.b32decode(secret.upper() + pad)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def verify_totp(secret: str, code: str, *, now: float | None = None,
                last_counter: int | None = None) -> int | None:
    """Return the matched counter, or None. ±1 step of clock skew;
    counters at or below ``last_counter`` never match again (replay)."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return None
    base = int((time.time() if now is None else now) // 30)
    for counter in (base, base - 1, base + 1):
        if counter < 0 or (last_counter is not None and counter <= last_counter):
            continue
        if hmac.compare_digest(_hotp(secret, counter), code):
            return counter
    return None


# --------------------------------------------------------------------- #
# Secret encryption at rest
# --------------------------------------------------------------------- #
def _encryption_key() -> bytes:
    from app.utils.jwt import get_secret_key

    return hashlib.sha256(
        b"zagros-admin-totp-v1:" + get_secret_key().encode()).digest()


def encrypt_secret(plaintext: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    sealed = AESGCM(_encryption_key()).encrypt(nonce, plaintext.encode(), None)
    return base64.urlsafe_b64encode(nonce + sealed).decode("ascii")


def decrypt_secret(value: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    raw = base64.urlsafe_b64decode(value.encode("ascii"))
    return AESGCM(_encryption_key()).decrypt(raw[:12], raw[12:], None).decode()


# --------------------------------------------------------------------- #
# Recovery codes (shown once, salted-hash at rest, single use)
# --------------------------------------------------------------------- #
def _normalize_recovery(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    codes = []
    for _ in range(count):
        raw = base64.b32encode(os.urandom(8)).decode("ascii").rstrip("=")[:10]
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def hash_recovery_codes(codes: list[str]) -> str:
    entries = []
    for code in codes:
        salt = secrets.token_hex(8)
        digest = hashlib.sha256(
            f"{salt}:{_normalize_recovery(code)}".encode()).hexdigest()
        entries.append(f"{salt}:{digest}")
    return json.dumps(entries)


def consume_recovery_code(stored_json: str | None, code: str) -> str | None:
    """If ``code`` matches a stored recovery code, return the remaining
    hashes JSON (code burned); otherwise None."""
    if not stored_json:
        return None
    try:
        entries = json.loads(stored_json)
    except ValueError:
        return None
    normalized = _normalize_recovery(code)
    if len(normalized) < 8:
        return None
    for entry in entries:
        salt, _, digest = str(entry).partition(":")
        candidate = hashlib.sha256(f"{salt}:{normalized}".encode()).hexdigest()
        if hmac.compare_digest(candidate, digest):
            entries.remove(entry)
            return json.dumps(entries)
    return None


def recovery_remaining(stored_json: str | None) -> int:
    try:
        return len(json.loads(stored_json or "[]"))
    except ValueError:
        return 0


# --------------------------------------------------------------------- #
# API keys
# --------------------------------------------------------------------- #
def generate_api_key() -> str:
    return API_KEY_PREFIX + secrets.token_urlsafe(32)


def hash_api_key(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode()).hexdigest()


def normalize_scopes(scopes) -> list[str]:
    if not isinstance(scopes, (list, tuple)) or not scopes:
        raise ValueError("scopes must be a non-empty list")
    cleaned = []
    for scope in scopes:
        scope = str(scope).strip().lower()
        if scope not in VALID_SCOPES:
            raise ValueError(f"unknown scope: {scope}")
        if scope not in cleaned:
            cleaned.append(scope)
    # write implies read; sudo implies write+read.
    if "sudo" in cleaned:
        cleaned = ["read", "write", "sudo"]
    elif "write" in cleaned and "read" not in cleaned:
        cleaned = ["read", "write"]
    return cleaned


# --------------------------------------------------------------------- #
# Storage helpers (legacy DB session)
# --------------------------------------------------------------------- #
def _models():
    from app.db.models import AdminApiKey, AdminSecuritySetting, AdminTotp

    return AdminTotp, AdminApiKey, AdminSecuritySetting


def ensure_tables(db) -> None:
    """Create the item-3 tables if missing (pre-migration safety net;
    the alembic revision is the canonical path)."""
    from app.db.models import AdminApiKey, AdminSecuritySetting, AdminTotp

    bind = db.get_bind()
    for model in (AdminTotp, AdminApiKey, AdminSecuritySetting):
        model.__table__.create(bind=bind, checkfirst=True)


def get_totp_row(db, username: str):
    AdminTotp, _, _ = _models()
    try:
        return db.query(AdminTotp).filter(
            AdminTotp.username == username).first()
    except Exception:  # noqa: BLE001 — pre-migration table absence
        db.rollback()
        return None


def get_or_create_totp_row(db, username: str):
    row = get_totp_row(db, username)
    if row is None:
        AdminTotp, _, _ = _models()
        row = AdminTotp(username=username, enabled=False, required=False)
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def global_totp_required(db) -> bool:
    _, _, AdminSecuritySetting = _models()
    try:
        row = db.get(AdminSecuritySetting, GLOBAL_REQUIRE_KEY)
    except Exception:  # noqa: BLE001 — table may not exist pre-migration
        db.rollback()
        return False
    return bool(row and str(row.value).lower() in ("1", "true", "yes"))


def set_global_totp_required(db, required: bool) -> None:
    _, _, AdminSecuritySetting = _models()
    ensure_tables(db)
    row = db.get(AdminSecuritySetting, GLOBAL_REQUIRE_KEY)
    if row is None:
        db.add(AdminSecuritySetting(
            key=GLOBAL_REQUIRE_KEY, value="1" if required else "0"))
    else:
        row.value = "1" if required else "0"
    db.commit()


def totp_required_for(db, username: str) -> bool:
    row = get_totp_row(db, username)
    if row is not None and row.required:
        return True
    return global_totp_required(db)


def enrollment_pending(db, username: str) -> bool:
    """Required by sudo/global policy but not yet enrolled."""
    if not totp_required_for(db, username):
        return False
    row = get_totp_row(db, username)
    return not (row is not None and row.enabled)


def check_login_code(db, username: str, code: str) -> str:
    """Verify a login second factor.

    Returns "not_enabled" (no 2FA on this admin), "ok", or "invalid".
    A matching recovery code is burned. Never raises on bad input.
    """
    row = get_totp_row(db, username)
    if row is None or not row.enabled or not row.secret_enc:
        return "not_enabled"
    code = (code or "").strip()
    if not code:
        return "invalid"
    try:
        secret = decrypt_secret(row.secret_enc)
    except Exception:  # noqa: BLE001 — corrupt row must not crash login
        return "invalid"
    counter = verify_totp(secret, code, last_counter=row.last_counter)
    if counter is not None:
        row.last_counter = counter
        db.commit()
        return "ok"
    remaining = consume_recovery_code(row.recovery_hashes, code)
    if remaining is not None:
        row.recovery_hashes = remaining
        db.commit()
        return "ok"
    return "invalid"


def totp_status(db, username: str) -> dict:
    row = get_totp_row(db, username)
    return {
        "enabled": bool(row and row.enabled),
        "required": bool(row and row.required),
        "global_required": global_totp_required(db),
        "enrollment_pending": enrollment_pending(db, username),
        "recovery_codes_remaining": recovery_remaining(
            row.recovery_hashes if row else None),
        "confirmed_at": (row.confirmed_at.isoformat()
                         if row and row.confirmed_at else None),
    }


# --------------------------------------------------------------------- #
# API key authentication
# --------------------------------------------------------------------- #
def authenticate_api_key(db, plaintext: str):
    """Return (username, scopes) for a live key, else None.

    Expiry and revocation are checked on every use; last_used_at is
    stamped (throttled to once a minute to avoid a write per request).
    """
    if not plaintext or not plaintext.startswith(API_KEY_PREFIX):
        return None
    _, AdminApiKey, _ = _models()
    try:
        row = db.query(AdminApiKey).filter(
            AdminApiKey.key_hash == hash_api_key(plaintext)).first()
    except Exception:  # noqa: BLE001 — pre-migration table absence
        db.rollback()
        return None
    if row is None or row.revoked_at is not None:
        return None
    now = datetime.utcnow()
    if row.expires_at is not None and row.expires_at <= now:
        return None
    if row.last_used_at is None or now - row.last_used_at > timedelta(minutes=1):
        row.last_used_at = now
        db.commit()
    try:
        scopes = json.loads(row.scopes or '["read"]')
    except ValueError:
        scopes = ["read"]
    return row.username, [s for s in scopes if s in VALID_SCOPES] or ["read"]


def api_key_view(row) -> dict:
    try:
        scopes = json.loads(row.scopes or '["read"]')
    except ValueError:
        scopes = ["read"]
    now = datetime.utcnow()
    return {
        "id": row.id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "scopes": scopes,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "revoked": row.revoked_at is not None,
        "expired": bool(row.expires_at and row.expires_at <= now),
        "last_used_at": (row.last_used_at.isoformat()
                         if row.last_used_at else None),
    }
