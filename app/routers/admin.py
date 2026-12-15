import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError

from app import xray
from app.db import Session, crud, get_db
from app.dependencies import get_admin_by_username, validate_admin
from app.models.admin import Admin, AdminCreate, AdminModify, Token
from app.utils import report, responses
from app.utils.jwt import create_admin_token
from config import LOGIN_NOTIFY_WHITE_LIST

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Admin"], prefix="/api", responses={401: responses._401})


def get_client_ip(request: Request) -> str:
    """The client's IP — from the transport peer ONLY (§1 L1).

    X-Forwarded-For used to be trusted unconditionally, so anyone
    could spoof the IP shown in login reports (and land their real IP
    on the login-notify whitelist by header). Proxy handling belongs
    to uvicorn's trusted-proxy config, not to a client header.
    """
    if request.client:
        return request.client.host
    return "Unknown"


# --------------------------------------------------------------------- #
# §1 M5: per-username+IP login failure throttling (the client API had
# one; the admin token endpoint — guarding human-chosen passwords —
# had none). Sliding window: _LOGIN_MAX_FAILURES failures inside
# _LOGIN_WINDOW_SECONDS lock the (username, ip) pair until the window
# slides; a successful login clears the pair. Bounded memory: stale
# pairs are pruned on write and the map is hard-capped.
# --------------------------------------------------------------------- #
import time as _time

_LOGIN_FAILURES: dict = {}
_LOGIN_WINDOW_SECONDS = 900
_LOGIN_MAX_FAILURES = 10
# Password spraying (one IP, many usernames) dodges the per-pair cap:
# a second, looser per-IP ceiling across all usernames. It only ever
# locks the attacker's own IP, never a victim account.
_LOGIN_IP_MAX_FAILURES = 50
_LOGIN_MAX_KEYS = 10_000


def _login_key(username: str, ip: str) -> tuple:
    return ((username or "").strip().lower(), ip or "Unknown")


def _login_throttled(username: str, ip: str, *, now: float = None) -> bool:
    now = _time.time() if now is None else now
    key = _login_key(username, ip)
    window = [t for t in _LOGIN_FAILURES.get(key, [])
              if now - t < _LOGIN_WINDOW_SECONDS]
    if window:
        _LOGIN_FAILURES[key] = window
    else:
        _LOGIN_FAILURES.pop(key, None)
    if len(window) >= _LOGIN_MAX_FAILURES:
        return True
    ip_failures = sum(
        1 for (_user, key_ip), stamps in list(_LOGIN_FAILURES.items())
        if key_ip == (ip or "Unknown")
        for t in stamps if now - t < _LOGIN_WINDOW_SECONDS)
    return ip_failures >= _LOGIN_IP_MAX_FAILURES


def _record_login_failure(username: str, ip: str, *, now: float = None) -> None:
    now = _time.time() if now is None else now
    key = _login_key(username, ip)
    if len(_LOGIN_FAILURES) >= _LOGIN_MAX_KEYS and key not in _LOGIN_FAILURES:
        oldest = min(_LOGIN_FAILURES, key=lambda k: min(_LOGIN_FAILURES[k], default=0))
        _LOGIN_FAILURES.pop(oldest, None)
    _LOGIN_FAILURES.setdefault(key, []).append(now)


def _clear_login_failures(username: str, ip: str) -> None:
    _LOGIN_FAILURES.pop(_login_key(username, ip), None)


@router.post("/admin/token", response_model=Token)
def admin_token(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    totp_code: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
):
    """Authenticate an admin and issue a token."""
    client_ip = get_client_ip(request)

    if _login_throttled(form_data.username, client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts; try again later",
            headers={"Retry-After": str(_LOGIN_WINDOW_SECONDS)},
        )

    dbadmin = validate_admin(db, form_data.username, form_data.password)
    if not dbadmin:
        _record_login_failure(form_data.username, client_ip)
        # Never hand the attempted password to the report layer (§1 H4).
        report.login(form_data.username, "🔒", client_ip, False)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    # Item 3: second factor. Only reached with a correct password, so
    # revealing "a code is required" leaks nothing to a password guesser.
    # Wrong codes count toward the same login throttle as wrong
    # passwords (rate-limited TOTP attempts); a missing code does not.
    from app import admin_security

    code_state = admin_security.check_login_code(
        db, dbadmin.username, totp_code or "")
    if code_state == "invalid":
        if not (totp_code or "").strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "totp_required",
                        "message": "Two-factor code required"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        _record_login_failure(form_data.username, client_ip)
        report.login(form_data.username, "🔒", client_ip, False)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "totp_invalid",
                    "message": "Invalid two-factor code"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    _clear_login_failures(form_data.username, client_ip)

    # Rebecca Services auth gate (§1.7) at login, mirroring the check in
    # Admin.get_admin: an exhausted non-sudo admin is refused a token.
    # (validate_admin returns a lightweight result without governance
    # fields — the gate reads the ORM row.)
    if not dbadmin.is_sudo:
        from app.db import crud as _crud
        from app.platform import services as _services

        refusal = _services.validate_admin_auth_allowed(
            _services.platform_session_factory(),
            _crud.get_admin(db, form_data.username))
        if refusal is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=refusal,
                headers={"WWW-Authenticate": "Bearer"},
            )

    if client_ip not in LOGIN_NOTIFY_WHITE_LIST:
        report.login(form_data.username, "🔒", client_ip, True)

    return Token(
        access_token=create_admin_token(form_data.username, dbadmin.is_sudo),
        totp_enrollment_required=admin_security.enrollment_pending(
            db, dbadmin.username),
    )


class _UiStateBody(BaseModel):
    tour_dismissed: Optional[bool] = None
    tour_completed: Optional[bool] = None
    checklist_dismissed: Optional[bool] = None


def _ui_state_payload(row) -> dict:
    return {
        "tour_dismissed": bool(row.tour_dismissed) if row else False,
        "tour_completed": bool(row and row.tour_completed_at),
        "checklist_dismissed": bool(row.checklist_dismissed) if row else False,
    }


@router.get("/admin/ui-state")
def get_admin_ui_state(db: Session = Depends(get_db),
                       admin: Admin = Depends(Admin.get_current)):
    """First-run tour / checklist state for the signed-in admin."""
    from app.db.models import AdminUiState

    row = db.query(AdminUiState).filter(
        AdminUiState.username == admin.username).first()
    return _ui_state_payload(row)


@router.put("/admin/ui-state")
def put_admin_ui_state(body: _UiStateBody,
                       db: Session = Depends(get_db),
                       admin: Admin = Depends(Admin.get_current)):
    """Persist tour dismissal/completion per admin (never another's)."""
    from datetime import datetime

    from app.db.models import AdminUiState

    row = db.query(AdminUiState).filter(
        AdminUiState.username == admin.username).first()
    if row is None:
        row = AdminUiState(username=admin.username)
        db.add(row)
    if body.tour_dismissed is not None:
        row.tour_dismissed = body.tour_dismissed
    if body.tour_completed is not None:
        row.tour_completed_at = datetime.utcnow() if body.tour_completed else None
    if body.checklist_dismissed is not None:
        row.checklist_dismissed = body.checklist_dismissed
    db.commit()
    db.refresh(row)
    return _ui_state_payload(row)


@router.post(
    "/admin",
    response_model=Admin,
    responses={403: responses._403, 409: responses._409},
)
def create_admin(
    new_admin: AdminCreate,
    db: Session = Depends(get_db),
    admin: Admin = Depends(Admin.check_sudo_admin),
):
    """Create a new admin if the current admin has sudo privileges."""
    try:
        dbadmin = crud.create_admin(db, new_admin)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Admin already exists")

    return dbadmin


@router.put(
    "/admin/{username}",
    response_model=Admin,
    responses={403: responses._403},
)
def modify_admin(
    modified_admin: AdminModify,
    dbadmin: Admin = Depends(get_admin_by_username),
    db: Session = Depends(get_db),
    current_admin: Admin = Depends(Admin.check_sudo_admin),
):
    """Modify an existing admin's details."""
    # f-panel-5: a sudo admin may now edit OTHER sudoers (incl. demotion —
    # is_sudo=False was silently dropped by the CRUD before). The one
    # remaining guard is self-demotion: the last sudoer locking themselves
    # out has no one left to re-promote them.
    if (dbadmin.username == current_admin.username and dbadmin.is_sudo
            and not modified_admin.is_sudo):
        raise HTTPException(
            status_code=403,
            detail="You cannot revoke your own sudo — ask another sudo admin or use zagros-cli.",
        )

    updated_admin = crud.update_admin(db, dbadmin, modified_admin)

    # Governance: changing the consumption cap re-evaluates it NOW —
    # raising the cap revives the users the reconciler suspended,
    # lowering it suspends the admin's users immediately.
    changed = crud.enforce_admin_consumption(db, updated_admin)
    _sync_core_after_limit_change(changed)

    return updated_admin


def _sync_core_after_limit_change(changed: dict) -> None:
    """Push suspend/revive transitions into the running xray core.

    The governance change is already committed at this point — a core that
    cannot restart (binary missing, mid-install, permission error) must NOT
    turn the admin-modify call into a 500. The scheduler's review loop
    re-runs the same enforcement every tick and retries the sync.
    """
    if not (changed.get("suspended") or changed.get("reactivated")):
        return
    # §2 H3: converge the transitioned users onto the platform
    # projection too — the Xray restart alone leaves platform cores and
    # nodes enforcing the old state.
    for transitioned in [*(changed.get("suspended") or []),
                         *(changed.get("reactivated") or [])]:
        crud.bridge_platform_status(transitioned)
    try:
        startup_config = xray.config.include_db_users()
        xray.core.restart(startup_config)
    except Exception as exc:  # noqa: BLE001 — sync is best-effort here
        logger.warning(f"core sync after governance change failed (scheduler will retry): {exc}")


@router.delete(
    "/admin/{username}",
    responses={403: responses._403},
)
def remove_admin(
    dbadmin: Admin = Depends(get_admin_by_username),
    db: Session = Depends(get_db),
    current_admin: Admin = Depends(Admin.check_sudo_admin),
):
    """Remove an admin from the database."""
    if dbadmin.is_sudo:
        raise HTTPException(
            status_code=403,
            detail="You're not allowed to delete sudo accounts. Use zagros-cli instead.",
        )

    crud.remove_admin(db, dbadmin)
    return {"detail": "Admin removed successfully"}


@router.get("/admin", response_model=Admin)
def get_current_admin(admin: Admin = Depends(Admin.get_current)):
    """Retrieve the current authenticated admin."""
    return admin



@router.get(
    "/admins",
    response_model=List[Admin],
    responses={403: responses._403},
)
def get_admins(
    offset: Optional[int] = None,
    limit: Optional[int] = None,
    username: Optional[str] = None,
    db: Session = Depends(get_db),
    admin: Admin = Depends(Admin.check_sudo_admin),
):
    """Fetch a list of admins with optional filters for pagination and username."""
    return crud.get_admins(db, offset, limit, username)


@router.post("/admin/{username}/users/disable", responses={403: responses._403, 404: responses._404})
def disable_all_active_users(
    dbadmin: Admin = Depends(get_admin_by_username),
    db: Session = Depends(get_db), admin: Admin = Depends(Admin.check_sudo_admin)
):
    """Disable all active users under a specific admin"""
    crud.disable_all_active_users(db=db, admin=dbadmin)
    startup_config = xray.config.include_db_users()
    xray.core.restart(startup_config)
    return {"detail": "Users successfully disabled"}


@router.post("/admin/{username}/users/activate", responses={403: responses._403, 404: responses._404})
def activate_all_disabled_users(
    dbadmin: Admin = Depends(get_admin_by_username),
    db: Session = Depends(get_db), admin: Admin = Depends(Admin.check_sudo_admin)
):
    """Activate all disabled users under a specific admin"""
    crud.activate_all_disabled_users(db=db, admin=dbadmin)
    startup_config = xray.config.include_db_users()
    xray.core.restart(startup_config)
    return {"detail": "Users successfully activated"}


@router.post(
    "/admin/usage/reset/{username}",
    response_model=Admin,
    responses={403: responses._403},
)
def reset_admin_usage(
    dbadmin: Admin = Depends(get_admin_by_username),
    db: Session = Depends(get_db),
    current_admin: Admin = Depends(Admin.check_sudo_admin)
):
    """Resets usage of admin."""
    return crud.reset_admin_usage(db, dbadmin)


@router.get(
    "/admin/usage/{username}",
    response_model=int,
    responses={403: responses._403},
)
def get_admin_usage(
    dbadmin: Admin = Depends(get_admin_by_username),
    current_admin: Admin = Depends(Admin.check_sudo_admin)
):
    """Retrieve the usage of given admin."""
    return dbadmin.users_usage


class DeletedUsageResetBody(BaseModel):
    service_id: Optional[int] = None


@router.post(
    "/admin/{username}/deleted-users-usage/reset",
    responses={403: responses._403, 404: responses._404},
)
def reset_admin_deleted_users_usage(
    body: DeletedUsageResetBody = None,
    dbadmin: Admin = Depends(get_admin_by_username),
    current_admin: Admin = Depends(Admin.check_sudo_admin),
):
    """Rebecca's Admins 'Reset deleted usage' action: zero the admin's
    per-service ``deleted_users_usage`` (one link when ``service_id``
    is given, else all of the admin's links)."""
    from app.platform import services as _services

    sf = _services.platform_session_factory()
    if sf is None:
        raise HTTPException(
            status_code=503,
            detail="Zagros platform runtime is not initialized")
    _services.reset_deleted_users_usage(
        sf, dbadmin.id, None if body is None else body.service_id)
    return {"detail": "Deleted users usage reset"}


# --------------------------------------------------------------------- #
# Item 3: admin two-factor (TOTP) + API keys.
#
# Self-service for every admin (sudo or not, DB row or env sudoer);
# enforcement switches are sudo-only. An API-key principal may NEVER
# manage security settings — a leaked key must not be able to enrol
# 2FA, mint more keys, or weaken policy. Sensitive changes re-require
# the account password so a stolen session alone is not enough.
# --------------------------------------------------------------------- #
from datetime import datetime as _dt, timedelta as _td


class _PasswordBody(BaseModel):
    password: str


class _TotpConfirmBody(BaseModel):
    code: str


class _TotpDisableBody(BaseModel):
    password: str
    code: str


class _ApiKeyCreateBody(BaseModel):
    name: str = ""
    scopes: List[str] = ["read"]
    expires_in_days: Optional[int] = None


class _TotpRequiredBody(BaseModel):
    required: bool


def _require_jwt_admin(admin: Admin) -> None:
    if getattr(admin, "auth_via", "jwt") == "api_key":
        raise HTTPException(
            status_code=403,
            detail="API keys cannot manage security settings — sign in "
                   "with your password")


def _verify_own_password(db: Session, username: str, password: str) -> None:
    from config import SUDOERS

    import hmac

    sudo_password = SUDOERS.get(username)
    if sudo_password is not None and hmac.compare_digest(
            sudo_password, password or ""):
        return
    row = crud.get_admin(db, username)
    if row is not None:
        from app.utils.passwords import verify_password

        if verify_password(password, row.hashed_password):
            return
    raise HTTPException(status_code=403, detail="the password is incorrect")


@router.get("/admin/security")
def own_security_status(db: Session = Depends(get_db),
                        admin: Admin = Depends(Admin.get_current)):
    from app import admin_security

    return {
        "username": admin.username,
        "is_sudo": admin.is_sudo,
        "totp": admin_security.totp_status(db, admin.username),
    }


@router.post("/admin/security/totp/enroll")
def totp_enroll(body: _PasswordBody, db: Session = Depends(get_db),
                admin: Admin = Depends(Admin.get_current)):
    """Start (or restart) enrolment: returns the secret + otpauth URI
    once. Nothing is enabled until /confirm proves the authenticator."""
    from app import admin_security

    _require_jwt_admin(admin)
    _verify_own_password(db, admin.username, body.password)
    admin_security.ensure_tables(db)
    row = admin_security.get_or_create_totp_row(db, admin.username)
    if row.enabled:
        raise HTTPException(
            status_code=409,
            detail="two-factor is already enabled — disable it first")
    secret = admin_security.generate_totp_secret()
    row.pending_secret_enc = admin_security.encrypt_secret(secret)
    db.commit()
    return {"secret": secret,
            "otpauth_uri": admin_security.totp_uri(admin.username, secret)}


@router.post("/admin/security/totp/confirm")
def totp_confirm(body: _TotpConfirmBody, db: Session = Depends(get_db),
                 admin: Admin = Depends(Admin.get_current)):
    """Confirm enrolment with a live code; recovery codes shown once."""
    from app import admin_security

    _require_jwt_admin(admin)
    row = admin_security.get_totp_row(db, admin.username)
    if row is None or not row.pending_secret_enc:
        raise HTTPException(status_code=400,
                            detail="no enrolment in progress")
    secret = admin_security.decrypt_secret(row.pending_secret_enc)
    counter = admin_security.verify_totp(secret, body.code)
    if counter is None:
        raise HTTPException(status_code=400,
                            detail="invalid two-factor code")
    recovery = admin_security.generate_recovery_codes()
    row.secret_enc = row.pending_secret_enc
    row.pending_secret_enc = None
    row.enabled = True
    row.last_counter = counter
    row.confirmed_at = _dt.utcnow()
    row.recovery_hashes = admin_security.hash_recovery_codes(recovery)
    db.commit()
    return {"enabled": True, "recovery_codes": recovery}


@router.post("/admin/security/totp/disable")
def totp_disable(body: _TotpDisableBody, db: Session = Depends(get_db),
                 admin: Admin = Depends(Admin.get_current)):
    from app import admin_security

    _require_jwt_admin(admin)
    _verify_own_password(db, admin.username, body.password)
    row = admin_security.get_totp_row(db, admin.username)
    if row is None or not row.enabled:
        raise HTTPException(status_code=400,
                            detail="two-factor is not enabled")
    if admin_security.totp_required_for(db, admin.username) \
            and not admin.is_sudo:
        raise HTTPException(
            status_code=403,
            detail="two-factor is required for your account by a sudo "
                   "admin and cannot be disabled")
    if admin_security.check_login_code(db, admin.username, body.code) != "ok":
        raise HTTPException(status_code=400,
                            detail="invalid two-factor code")
    row.enabled = False
    row.secret_enc = None
    row.pending_secret_enc = None
    row.recovery_hashes = None
    row.last_counter = None
    row.confirmed_at = None
    db.commit()
    return {"enabled": False}


@router.post("/admin/security/totp/recovery/regenerate")
def totp_recovery_regenerate(body: _TotpDisableBody,
                             db: Session = Depends(get_db),
                             admin: Admin = Depends(Admin.get_current)):
    from app import admin_security

    _require_jwt_admin(admin)
    _verify_own_password(db, admin.username, body.password)
    row = admin_security.get_totp_row(db, admin.username)
    if row is None or not row.enabled:
        raise HTTPException(status_code=400,
                            detail="two-factor is not enabled")
    if admin_security.check_login_code(db, admin.username, body.code) != "ok":
        raise HTTPException(status_code=400,
                            detail="invalid two-factor code")
    recovery = admin_security.generate_recovery_codes()
    row.recovery_hashes = admin_security.hash_recovery_codes(recovery)
    db.commit()
    return {"recovery_codes": recovery}


@router.get("/admin/security/api-keys")
def list_own_api_keys(db: Session = Depends(get_db),
                      admin: Admin = Depends(Admin.get_current)):
    from app import admin_security
    from app.db.models import AdminApiKey

    _require_jwt_admin(admin)
    try:
        rows = db.query(AdminApiKey).filter(
            AdminApiKey.username == admin.username).order_by(
            AdminApiKey.id.desc()).all()
    except Exception:  # noqa: BLE001 — pre-migration
        db.rollback()
        rows = []
    return {"api_keys": [admin_security.api_key_view(r) for r in rows]}


@router.post("/admin/security/api-keys")
def create_own_api_key(body: _ApiKeyCreateBody,
                       db: Session = Depends(get_db),
                       admin: Admin = Depends(Admin.get_current)):
    """Mint a key; plaintext returned exactly once."""
    from app import admin_security
    from app.db.models import AdminApiKey

    _require_jwt_admin(admin)
    try:
        scopes = admin_security.normalize_scopes(body.scopes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if "sudo" in scopes and not admin.is_sudo:
        raise HTTPException(
            status_code=403,
            detail="only a sudo admin can mint a sudo-scoped key")
    expires_at = None
    if body.expires_in_days is not None:
        if body.expires_in_days < 1 or body.expires_in_days > 3650:
            raise HTTPException(
                status_code=422,
                detail="expires_in_days must be between 1 and 3650")
        expires_at = _dt.utcnow() + _td(days=body.expires_in_days)
    admin_security.ensure_tables(db)
    plaintext = admin_security.generate_api_key()
    import json as _json

    row = AdminApiKey(
        username=admin.username,
        name=(body.name or "").strip()[:128],
        key_prefix=plaintext[:12],
        key_hash=admin_security.hash_api_key(plaintext),
        scopes=_json.dumps(scopes),
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {**admin_security.api_key_view(row), "api_key": plaintext}


@router.delete("/admin/security/api-keys/{key_id}")
def revoke_own_api_key(key_id: int, db: Session = Depends(get_db),
                       admin: Admin = Depends(Admin.get_current)):
    from app.db.models import AdminApiKey

    _require_jwt_admin(admin)
    row = db.query(AdminApiKey).filter(
        AdminApiKey.id == key_id,
        AdminApiKey.username == admin.username).first()
    if row is None:
        raise HTTPException(status_code=404, detail="API key not found")
    if row.revoked_at is None:
        row.revoked_at = _dt.utcnow()
        db.commit()
    return {"revoked": key_id}


# --- sudo enforcement -------------------------------------------------- #
@router.get("/admin/security/admins")
def security_admins_overview(db: Session = Depends(get_db),
                            admin: Admin = Depends(Admin.check_sudo_admin)):
    from app import admin_security
    from config import SUDOERS

    _require_jwt_admin(admin)
    usernames = [a.username for a in crud.get_admins(db)]
    for name in SUDOERS:
        if name not in usernames:
            usernames.append(name)
    return {
        "global_required": admin_security.global_totp_required(db),
        "admins": [
            {"username": name,
             **admin_security.totp_status(db, name)}
            for name in usernames
        ],
    }


@router.put("/admin/security/global")
def set_global_totp_requirement(body: _TotpRequiredBody,
                                db: Session = Depends(get_db),
                                admin: Admin = Depends(Admin.check_sudo_admin)):
    from app import admin_security

    _require_jwt_admin(admin)
    admin_security.set_global_totp_required(db, body.required)
    return {"global_required": body.required}


@router.put("/admin/security/admins/{username}/totp-required")
def set_admin_totp_required(username: str, body: _TotpRequiredBody,
                            db: Session = Depends(get_db),
                            admin: Admin = Depends(Admin.check_sudo_admin)):
    from app import admin_security
    from config import SUDOERS

    _require_jwt_admin(admin)
    if username not in SUDOERS and crud.get_admin(db, username) is None:
        raise HTTPException(status_code=404, detail="Admin not found")
    admin_security.ensure_tables(db)
    row = admin_security.get_or_create_totp_row(db, username)
    row.required = body.required
    db.commit()
    return {"username": username, "required": body.required}


@router.post("/admin/security/admins/{username}/totp/reset")
def reset_admin_totp(username: str, db: Session = Depends(get_db),
                     admin: Admin = Depends(Admin.check_sudo_admin)):
    """Sudo rescue: clear another admin's 2FA (lost authenticator +
    recovery codes). Their ``required`` flag is left untouched."""
    from app import admin_security

    _require_jwt_admin(admin)
    row = admin_security.get_totp_row(db, username)
    if row is None:
        raise HTTPException(status_code=404, detail="Admin not found")
    row.enabled = False
    row.secret_enc = None
    row.pending_secret_enc = None
    row.recovery_hashes = None
    row.last_counter = None
    row.confirmed_at = None
    db.commit()
    return {"username": username, "enabled": False}
