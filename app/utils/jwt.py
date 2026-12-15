import time
import jwt
from base64 import b64decode, b64encode
from datetime import datetime, timedelta
from functools import lru_cache
from hashlib import sha256
from math import ceil
from typing import Union


from config import JWT_ACCESS_TOKEN_EXPIRE_MINUTES


@lru_cache(maxsize=None)
def get_secret_key():
    from app.db import GetDB, get_jwt_secret_key

    with GetDB() as db:
        secret = get_jwt_secret_key(db)
    if not secret:
        # The init_jwt_table migration seeds this row. Inventing a secret
        # here would silently invalidate every token already issued, so the
        # honest move is to say what is wrong and how to fix it.
        raise RuntimeError(
            "JWT secret is missing from the database — run the migrations "
            "(revision 'init_jwt_table' seeds it) before issuing or "
            "verifying tokens")
    return secret


def _effective_expire_minutes() -> int:
    """Token lifetime: the database override wins over the environment.

    Settings -> Security can change this without editing ``.env`` (which would
    need a restart). The override lives in the *platform* database, so this
    resolves the running runtime exactly like the scheduler jobs do; if the
    runtime is not up yet, the environment value applies.
    """
    try:
        import app as _app

        runtime = getattr(getattr(_app, "app", None), "state", None)
        runtime = getattr(runtime, "zagros", None)
        if runtime is not None:
            from app.platform.settings_kv import load

            with runtime.session_factory() as session:
                override = load(session, "security", {}).get("token_expire_minutes")
            if override is not None:
                return int(override)
    except Exception:  # noqa: BLE001 - never break token creation
        pass
    return int(JWT_ACCESS_TOKEN_EXPIRE_MINUTES)


# §1 M8: admin token lifetimes are bounded — never non-expiring,
# never absurd. The endpoint validates its input into the same range;
# issuance clamps again so a hostile env/DB value cannot slip past.
MAX_TOKEN_LIFETIME_MINUTES = 30 * 24 * 60  # 30 days


def sudoer_token_epoch() -> int:
    """The env sudoer's token epoch, from the platform settings KV.

    The sudoer has no legacy DB row, so its epoch — the counter that
    revokes its outstanding tokens (§1 M8) — lives in the security
    settings document. Best-effort 0 when no runtime is up."""
    try:
        import app as _app

        runtime = getattr(getattr(_app, "app", None), "state", None)
        runtime = getattr(runtime, "zagros", None)
        if runtime is None:
            return 0
        from app.platform.settings_kv import load

        with runtime.session_factory() as session:
            doc = load(session, "security", {})
        return int(doc.get("sudoer_token_epoch") or 0)
    except Exception:  # noqa: BLE001 — epoch lookup must never break auth
        return 0


def bump_sudoer_token_epoch() -> int:
    """Increment the sudoer epoch (revokes all its tokens); returns it."""
    import app as _app

    runtime = getattr(getattr(_app, "app", None), "state", None)
    runtime = getattr(runtime, "zagros", None)
    if runtime is None:
        raise RuntimeError("platform runtime is not available")
    from app.platform.settings_kv import load, save

    with runtime.session_factory() as session:
        doc = load(session, "security", {})
    if not isinstance(doc, dict):
        doc = {}
    doc["sudoer_token_epoch"] = int(doc.get("sudoer_token_epoch") or 0) + 1
    save(runtime.session_factory, "security", doc)
    return doc["sudoer_token_epoch"]


def _admin_token_epoch(username: str, is_sudo: bool) -> int:
    if is_sudo:
        return sudoer_token_epoch()
    try:
        from app.db import GetDB, crud

        with GetDB() as db:
            row = crud.get_admin(db, username)
        return int(getattr(row, "token_epoch", 0) or 0) if row else 0
    except Exception:  # noqa: BLE001 — best-effort at issuance
        return 0


def create_admin_token(username: str, is_sudo=False) -> str:
    data = {"sub": username, "access": "sudo" if is_sudo else "admin", "iat": datetime.utcnow()}
    minutes = _effective_expire_minutes()
    if minutes <= 0:
        # §1 M8: a 0/negative lifetime used to mint NON-EXPIRING tokens.
        minutes = int(JWT_ACCESS_TOKEN_EXPIRE_MINUTES) \
            if int(JWT_ACCESS_TOKEN_EXPIRE_MINUTES) > 0 else 1440
    minutes = min(minutes, MAX_TOKEN_LIFETIME_MINUTES)
    data["exp"] = datetime.utcnow() + timedelta(minutes=minutes)
    data["epoch"] = _admin_token_epoch(username, is_sudo)
    encoded_jwt = jwt.encode(data, get_secret_key(), algorithm="HS256")
    return encoded_jwt


def get_admin_payload(token: str) -> Union[dict, None]:
    try:
        payload = jwt.decode(token, get_secret_key(), algorithms=["HS256"])
        username: str = payload.get("sub")
        access: str = payload.get("access")
        if not username or access not in ('admin', 'sudo'):
            return
        try:
            created_at = datetime.utcfromtimestamp(payload['iat'])
        except KeyError:
            created_at = None

        return {"username": username, "is_sudo": access == "sudo", "created_at": created_at,
                "epoch": int(payload.get("epoch") or 0)}
    except jwt.exceptions.PyJWTError:
        return


def _sub_signing_secrets() -> list[str]:
    """Primary secret first, then the source panels' secrets accepted for
    OLD subscription links (f-import-links)."""
    try:
        candidates = [get_secret_key()]
    except Exception:  # noqa: BLE001 - missing primary: fallbacks still work
        candidates = []
    candidates.extend(_imported_sub_secrets())
    return candidates


@lru_cache(maxsize=1)
def _imported_sub_secrets() -> tuple[str, ...]:
    """Secrets of MIGRATED source panels (Marzban/Pasarguard ``jwt.secret_key``).

    A migration must not break the subscription URLs users already have
    saved in their clients. Those URLs are signed with the SOURCE panel's
    JWT secret, so after a restore the source's secret is installed ALONGSIDE
    ours (never instead of it) — old links validate against it while every
    new link keeps being signed with this panel's own secret.
    """
    try:
        import app as _app

        runtime = getattr(getattr(_app, "app", None), "state", None)
        runtime = getattr(runtime, "zagros", None)
        if runtime is None:
            return ()
        from app.platform.settings_kv import load

        stored = load(runtime.session_factory, "security", {}).get(
            "imported_sub_secrets")
        if not isinstance(stored, list):
            return ()
        return tuple(str(s) for s in stored if isinstance(s, str) and s)
    except Exception:  # noqa: BLE001 - fallbacks are best-effort
        return ()


def invalidate_imported_sub_secrets() -> None:
    _imported_sub_secrets.cache_clear()


def install_imported_sub_secret(secret: str) -> bool:
    """Accept *secret* for old-link validation. Idempotent; True if added."""
    secret = str(secret or "").strip()
    if len(secret) < 16:
        return False
    try:
        if secret == get_secret_key():
            return False
    except Exception:  # noqa: BLE001 - store it even without a primary yet
        pass
    import app as _app

    runtime = getattr(getattr(_app, "app", None), "state", None)
    runtime = getattr(runtime, "zagros", None)
    if runtime is None:
        return False
    from app.platform.settings_kv import load, save

    doc = load(runtime.session_factory, "security", {})
    if not isinstance(doc, dict):
        doc = {}
    stored = [str(s) for s in (doc.get("imported_sub_secrets") or [])
              if isinstance(s, str) and s]
    if secret in stored:
        invalidate_imported_sub_secrets()
        return False
    stored.append(secret)
    doc["imported_sub_secrets"] = stored[-5:]
    save(runtime.session_factory, "security", doc)
    invalidate_imported_sub_secrets()
    return True


def _legacy_hmac_signature(data_b64_str: str, secret: str) -> str:
    """Full-length HMAC-SHA256 signature for a legacy token (§1 M1)."""
    import hmac as _hmac

    return b64encode(
        _hmac.new(secret.encode('utf-8'), data_b64_str.encode('utf-8'),
                  sha256).digest(),
        altchars=b'-_'
    ).decode('utf-8').rstrip('=')


def _legacy_truncated_signature(data_b64_str: str, secret: str) -> str:
    """The pre-M1 signature (truncated plain SHA-256) — verify-only, so
    links issued before the hardening keep working until revoked."""
    return b64encode(
        sha256((data_b64_str + secret).encode('utf-8')).digest(),
        altchars=b'-_'
    ).decode('utf-8')[:10]


def create_subscription_token(username: str, issued_at: float | None = None) -> str:
    """Mint the legacy subscription token for ``username``.

    ``issued_at`` (epoch seconds) pins the token's issuance instant. The
    default (now) is for one-shot deliveries (bot messages, portal page);
    serializers pass the user's STORED issuance instant (creation, or the
    last revocation when newer) so a response payload is byte-stable
    across reads instead of minting a fresh token on every serialization
    (bug hunt §1 M1, absorbed by seam map §2.11). Validation only requires
    issuance >= the user's creation and > the last revocation, so a
    pinned token stays valid until the next revoke rotates it.

    §1 M1 remainder: the signature is now a FULL-LENGTH HMAC-SHA256
    (the old mint truncated a plain SHA-256 to 10 base64 chars / 60
    bits and compared with ==). Verification dual-accepts the old
    format via hmac.compare_digest (§4 L2). No hard max-age is imposed:
    byte-stable pinned issuance means an age cap would invalidate the
    very tokens the panel itself serves; revocation is the bound."""
    data = username + ',' + str(ceil(issued_at if issued_at is not None else time.time()))
    data_b64_str = b64encode(data.encode('utf-8'), altchars=b'-_').decode('utf-8').rstrip('=')
    return data_b64_str + _legacy_hmac_signature(data_b64_str, get_secret_key())


def create_key_subscription_token(username: str, credential_key: str) -> str:
    """Mint the KEY subscription token (seam map §2.3): a JWT whose
    ``kid`` carries the credential key's fingerprint. Resolvers accept it
    only while the fingerprint matches the user's CURRENT key, so
    rotating the key kills every previously minted key URL at once —
    the token itself never expires and never contains the key."""
    from app.platform.credentials import key_fingerprint

    data = {
        "sub": username,
        "access": "subscription",
        "kid": key_fingerprint(credential_key),
        # Float epoch, not a datetime: resolvers compare the issuance
        # against created_at / sub_revoked_at, whose microsecond
        # precision would silently beat a second-precision iat minted
        # in the same second as the create/revoke it belongs to.
        "iat": time.time(),
    }
    return jwt.encode(data, get_secret_key(), algorithm="HS256")


def get_subscription_payload(token: str) -> Union[dict, None]:
    try:
        if len(token) < 15:
            return

        if token.startswith("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."):
            for secret in _sub_signing_secrets():
                try:
                    payload = jwt.decode(token, secret, algorithms=["HS256"])
                except jwt.exceptions.PyJWTError:
                    continue
                if payload.get("access") == "subscription":
                    out = {"username": payload['sub'], "created_at": datetime.utcfromtimestamp(payload['iat'])}
                    if payload.get("kid"):
                        # key token: the resolver MUST verify the
                        # fingerprint against the user's current key.
                        out["key_id"] = payload["kid"]
                    return out
            return
        else:
            import hmac as _hmac
            import logging

            # §1 M1/§4 L2: try the current full-length HMAC format
            # first, then the legacy truncated format — both with
            # constant-time comparison, over every accepted secret.
            attempts: list[tuple[str, str, object]] = []
            if len(token) > 43:
                attempts.append((token[:-43], token[-43:], _legacy_hmac_signature))
            attempts.append((token[:-10], token[-10:], _legacy_truncated_signature))
            for u_token, u_signature, signer in attempts:
                try:
                    u_token_dec = b64decode(
                        (u_token.encode('utf-8') + b'=' * (-len(u_token.encode('utf-8')) % 4)),
                        altchars=b'-_', validate=True)
                    u_token_dec_str = u_token_dec.decode('utf-8')
                except Exception:  # noqa: BLE001 — §4 L2: typed catch, not bare
                    logging.getLogger(__name__).debug(
                        "subscription token segment is not valid base64")
                    continue
                for secret in _sub_signing_secrets():
                    if _hmac.compare_digest(u_signature, signer(u_token, secret)):
                        u_username = u_token_dec_str.split(',')[0]
                        u_created_at = int(u_token_dec_str.split(',')[1])
                        return {"username": u_username, "created_at": datetime.utcfromtimestamp(u_created_at)}
            return
    except jwt.exceptions.PyJWTError:
        return
