from datetime import datetime, timezone, timedelta
from typing import List, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, ConfigDict, field_validator

from app.db import Session, crud, get_db
from app.utils.jwt import get_admin_payload
from app.utils.passwords import pwd_context  # noqa: F401  (re-exported)
from config import SUDOERS
# auto_error=False so an API key may also arrive via the X-API-Key header;
# get_current/check_sudo_admin raise the 401 themselves when neither
# credential is present (same outward contract as before).
oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/admin/token", auto_error=False)  # Admin view url


def _validate_discord_webhook_url(value):
    """§4 M2: validate a Discord webhook URL by PARSING it, not by
    prefix. The old startswith('https://discord.com') check passed
    https://discord.com@127.0.0.1:8000/hook — discord.com lands in the
    userinfo and the panel POSTs report events to 127.0.0.1 (SSRF).
    Require: https scheme, no userinfo, host discord.com /
    discordapp.com or a subdomain of either."""
    if not value:
        return value
    from urllib.parse import urlparse

    try:
        parsed = urlparse(str(value))
        host = (parsed.hostname or "").lower()
    except ValueError:
        raise ValueError("Discord webhook URL is not parseable") from None
    if parsed.scheme != "https" or parsed.username or parsed.password:
        raise ValueError(
            "Discord webhook must be an https URL without credentials")
    if not any(host == domain or host.endswith("." + domain)
               for domain in ("discord.com", "discordapp.com")):
        raise ValueError(
            "Discord webhook host must be discord.com or discordapp.com")
    return value


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    # Item 3: True when sudo/global policy requires TOTP and this admin
    # has not enrolled yet (panel access is limited to security settings
    # until enrolment completes).
    totp_enrollment_required: bool = False


class ServiceLinkLimits(BaseModel):
    """One Rebecca per-assignee link as carried on the admin payload
    (seam map §1.7 ``service_limits`` — endpoint #7's field set, keyed by
    ``service_id``). Counters are read-only projections on responses;
    only the limit fields are writable through the sync."""
    service_id: int
    traffic_limit_mode: Optional[str] = None
    data_limit: Optional[int] = None
    show_user_traffic: Optional[bool] = None
    users_limit: Optional[int] = None
    delete_user_usage_limit_enabled: Optional[bool] = None
    delete_user_usage_limit: Optional[int] = None
    usage_coefficient: Optional[float] = None
    # read-only counters (responses only)
    used_traffic: Optional[int] = None
    lifetime_used_traffic: Optional[int] = None
    created_traffic: Optional[int] = None
    deleted_users_usage: Optional[int] = None


class Admin(BaseModel):
    # Legacy admins.id. Ownership gates compare a platform user's
    # admin_id against the caller (routers._assert_platform_user_owner,
    # admin_api._platform_user_or_404, dashboard snapshot scoping);
    # without this field model_validate(dbadmin) silently dropped the id
    # and EVERY non-sudo caller (a real reseller / the sales bridge)
    # got "user not found" for their own users on devices,
    # subscription-token, app-credentials, core-credentials and stats
    # (sales spec §1.4.2). Tests that mocked the caller with
    # SimpleNamespace(id=...) hid it.
    id: Optional[int] = None
    username: str
    is_sudo: bool
    # f-panel-5: permission matrix document (None = historical default)
    permissions: Optional[dict] = None
    telegram_id: Optional[int] = None
    discord_webhook: Optional[str] = None
    users_usage: Optional[int] = None
    created_at: Optional[datetime] = None
    # --------------------------------------------------------- #
    # Admin governance. None = unlimited / no expiry.
    #   * max_users — hard cap on owned users
    #   * expire_at — admin account expiry (login + API both die)
    #   * traffic_alloc_limit — cap on SUM(users' data_limit)
    #   * traffic_consume_limit — cap on SUM(users' lifetime traffic)
    # The last two are computed aggregates (list endpoint only).
    # --------------------------------------------------------- #
    max_users: Optional[int] = None
    expire_at: Optional[datetime] = None
    traffic_alloc_limit: Optional[int] = None
    traffic_consume_limit: Optional[int] = None
    # f-reseller-policy-1: creation-side policy (see db/models.py Admin).
    allowed_template_ids: Optional[List[int]] = None
    max_user_duration_days: Optional[int] = None
    clamp_user_expiry: Optional[bool] = None
    # Rebecca Services (§1.3/§1.7): per-service limits gate + this
    # admin's link rows (two-way editable with endpoint #7).
    use_service_limits: Optional[bool] = None
    service_limits: Optional[List[ServiceLinkLimits]] = None
    users_count: Optional[int] = None
    users_lifetime_usage: Optional[int] = None
    users_allocated_traffic: Optional[int] = None
    # Item 3: how this principal authenticated. "api_key" principals carry
    # their key scopes and may never manage security settings themselves.
    auth_via: str = "jwt"
    api_scopes: Optional[List[str]] = None
    model_config = ConfigDict(from_attributes=True)

    @property
    def is_expired(self) -> bool:
        if self.expire_at is None:
            return False
        expiry = self.expire_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return expiry <= datetime.now(timezone.utc)

    @field_validator("allowed_template_ids", mode="before")
    @classmethod
    def _template_ids_from_json(cls, v):
        """The column is TEXT — decode/encode the id list transparently."""
        import json as _json
        if v is None or v == "":
            return None
        if isinstance(v, str):
            try:
                v = _json.loads(v)
            except ValueError:
                return None
        if isinstance(v, (list, tuple)):
            return [int(i) for i in v if str(i).strip().lstrip("-").isdigit()]
        return None

    @field_validator("permissions", mode="before")
    @classmethod
    def _permissions_from_json(cls, v):
        """The column is TEXT — decode the JSON document transparently."""
        if isinstance(v, str):
            import json as _json
            try:
                return _json.loads(v)
            except Exception:  # noqa: BLE001 — corrupt JSON = default perms
                return None
        return v

    @field_validator("users_usage",  mode='before')
    def cast_to_int(cls, v):
        if v is None:  # Allow None values
            return v
        if isinstance(v, float):  # Allow float to int conversion
            return int(v)
        if isinstance(v, int):  # Allow integers directly
            return v
        raise ValueError("must be an integer or a float, not a string")  # Reject strings

    @classmethod
    def _get_admin_via_api_key(cls, token: str, db: Session):
        """Authenticate a ``zgk_…`` API key as its owning admin.

        The key acts with the owner's identity but only within its
        scopes: sudo powers require BOTH a sudo owner and the ``sudo``
        scope. Expiry/revocation/governance gates apply exactly as for
        a JWT session.
        """
        from app import admin_security

        resolved = admin_security.authenticate_api_key(db, token)
        if resolved is None:
            return
        username, scopes = resolved
        if username in SUDOERS:
            return cls(username=username, is_sudo="sudo" in scopes,
                       auth_via="api_key", api_scopes=scopes)
        dbadmin = crud.get_admin(db, username)
        if not dbadmin:
            return
        if crud.admin_is_expired(dbadmin):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin account expired",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not dbadmin.is_sudo:
            from app.platform import services as _services

            refusal = _services.validate_admin_auth_allowed(
                _services.platform_session_factory(), dbadmin)
            if refusal is not None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=refusal,
                    headers={"WWW-Authenticate": "Bearer"},
                )
        admin = cls.model_validate(dbadmin)
        admin.is_sudo = bool(dbadmin.is_sudo and "sudo" in scopes)
        admin.auth_via = "api_key"
        admin.api_scopes = scopes
        return admin

    @classmethod
    def get_admin(cls, token: str, db: Session):
        if token and token.startswith("zgk_"):
            return cls._get_admin_via_api_key(token, db)
        payload = get_admin_payload(token)
        if not payload:
            return

        if payload['username'] in SUDOERS and payload['is_sudo'] is True:
            # §1 M8: the sudoer used to return BEFORE every revocation
            # check — its tokens were unrevocable while the JWT secret
            # stood. The KV-held epoch now gates it like any admin.
            from app.utils.jwt import sudoer_token_epoch

            if int(payload.get("epoch") or 0) != sudoer_token_epoch():
                return
            return cls(username=payload['username'], is_sudo=True)

        dbadmin = crud.get_admin(db, payload['username'])
        if not dbadmin:
            return

        # §1 M8: a bumped token epoch revokes every token issued before
        # it, without touching the admin's password.
        if int(payload.get("epoch") or 0) != int(
                getattr(dbadmin, "token_epoch", 0) or 0):
            return

        if dbadmin.password_reset_at:
            if not payload.get("created_at"):
                return
            # ``iat`` is whole seconds (floored) while the reset stamp keeps
            # sub-second precision — and MySQL DATETIME(0) *rounds* it up.
            # A token issued in the same second as the reset must survive,
            # otherwise a sign-in right after ``zagros reset-admin`` (or a
            # password change in Settings) is bounced as "session expired".
            if dbadmin.password_reset_at > payload["created_at"] + timedelta(seconds=1):
                return

        # Admin governance: an expired admin's token is dead. Login,
        # creating users, editing — everything goes through this gate, so
        # expiring the account suspends ALL of the admin's powers at once.
        if crud.admin_is_expired(dbadmin):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin account expired",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # Rebecca Services auth gate (§1.7): a non-sudo admin whose
        # traffic limit is exhausted is refused auth entirely (Rebecca's
        # ValidateAuthAllowed). Sudo bypasses.
        if not dbadmin.is_sudo:
            from app.platform import services as _services

            refusal = _services.validate_admin_auth_allowed(
                _services.platform_session_factory(), dbadmin)
            if refusal is not None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=refusal,
                    headers={"WWW-Authenticate": "Bearer"},
                )

        return cls.model_validate(dbadmin)

    @classmethod
    def _resolve(cls, request, db: Session, token: Optional[str]):
        """Shared credential resolution + item-3 gates.

        * API key may arrive as Bearer or X-API-Key.
        * A read-scoped key cannot mutate (safe methods only).
        * An admin under a sudo/global TOTP requirement who has not
          enrolled yet can reach ONLY the security settings (and their
          own profile) until enrolment completes — enforcement without
          a lockout.
        """
        if not token and request is not None:
            token = request.headers.get("x-api-key") or None
        admin = cls.get_admin(token, db) if token else None
        if not admin:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if request is not None:
            method = (request.method or "GET").upper()
            path = request.url.path
            if admin.auth_via == "api_key":
                scopes = admin.api_scopes or ["read"]
                if method not in ("GET", "HEAD", "OPTIONS") \
                        and "write" not in scopes:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="API key scope is read-only")
            elif admin.auth_via == "jwt":
                from app import admin_security

                try:
                    pending = admin_security.enrollment_pending(
                        db, admin.username)
                except Exception:  # noqa: BLE001 — pre-migration safety
                    db.rollback()
                    pending = False
                if pending and not (
                        path.startswith("/api/admin/security")
                        or path == "/api/admin"):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail={
                            "code": "totp_enrollment_required",
                            "message": "Two-factor authentication is "
                                       "required for your account — "
                                       "enrol in Settings → Security "
                                       "to continue.",
                        })
        return admin

    @classmethod
    def get_current(cls,
                    request: Request = None,
                    db: Session = Depends(get_db),
                    token: str = Depends(oauth2_scheme)):
        return cls._resolve(request, db, token)

    @classmethod
    def check_sudo_admin(cls,
                         request: Request = None,
                         db: Session = Depends(get_db),
                         token: str = Depends(oauth2_scheme)):
        admin = cls._resolve(request, db, token)
        if not admin.is_sudo:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You're not allowed"
            )
        return admin


class AdminCreate(Admin):
    password: str
    telegram_id: Optional[int] = None
    discord_webhook: Optional[str] = None
    permissions: Optional[dict] = None

    @property
    def hashed_password(self):
        return pwd_context.hash(self.password)

    @field_validator("discord_webhook")
    @classmethod
    def validate_discord_webhook(cls, value):
        return _validate_discord_webhook_url(value)


class AdminModify(BaseModel):
    password: Optional[str] = None
    is_sudo: bool
    # Full replacement when present; absent = keep; explicit null = default.
    permissions: Optional[dict] = None
    telegram_id: Optional[int] = None
    discord_webhook: Optional[str] = None
    # Governance fields. Presence is tracked via model_fields_set so the
    # CRUD layer can distinguish "keep the current value" (field absent)
    # from "clear the limit" (field present with null/0).
    max_users: Optional[int] = None
    expire_at: Optional[datetime] = None
    traffic_alloc_limit: Optional[int] = None
    traffic_consume_limit: Optional[int] = None
    # f-reseller-policy-1: same presence semantics as the other caps.
    allowed_template_ids: Optional[List[int]] = None
    max_user_duration_days: Optional[int] = None
    clamp_user_expiry: Optional[bool] = None
    # Rebecca Services (§1.7): presence-tracked like the governance caps.
    use_service_limits: Optional[bool] = None
    service_limits: Optional[List[ServiceLinkLimits]] = None

    @property
    def hashed_password(self):
        if self.password:
            return pwd_context.hash(self.password)

    @field_validator("discord_webhook")
    @classmethod
    def validate_discord_webhook(cls, value):
        return _validate_discord_webhook_url(value)


class AdminPartialModify(AdminModify):
    """PATCH-style variant: every field optional (absent = keep current).

    Fields are redeclared with ``None`` defaults — merely re-annotating
    them ``Optional`` would still leave them REQUIRED to pydantic, which
    previously forced callers to pass every key explicitly.
    """
    password: Optional[str] = None
    is_sudo: Optional[bool] = None
    telegram_id: Optional[int] = None
    discord_webhook: Optional[str] = None
    max_users: Optional[int] = None
    expire_at: Optional[datetime] = None
    traffic_alloc_limit: Optional[int] = None
    traffic_consume_limit: Optional[int] = None
    allowed_template_ids: Optional[List[int]] = None
    max_user_duration_days: Optional[int] = None
    clamp_user_expiry: Optional[bool] = None
    use_service_limits: Optional[bool] = None
    service_limits: Optional[List[ServiceLinkLimits]] = None


class AdminInDB(Admin):
    username: str
    hashed_password: str

    def verify_password(self, plain_password):
        return pwd_context.verify(plain_password, self.hashed_password)


class AdminValidationResult(BaseModel):
    username: str
    is_sudo: bool
