"""Service-only client provisioning gate (the operator's ruling, 2026-12-10:
«ببندش: API هم فقط از سرویس»).

Clients are creatable ONLY via Services — dashboard and API alike, sudo
and non-sudo alike. Direct inbound grants (``core_access``, explicit
``proxies``/``inbounds`` selections, template-carried grants, bulk
inbound adds) are rejected at the API layer with a clear error.

Existing users created before this gate (``service_id IS NULL`` with
direct grants — review-test, ali-ovpn, ali-game on the review panel)
are grandfathered read-only: their access keeps working, non-grant
fields stay editable, and assigning them a service (migration into
the model) is allowed. What they cannot do is receive NEW direct
grants, and a service-managed user cannot be unassigned back into
direct-grant land.

Enforcement lives at the API layer only; ``crud.set_user_service``
and internal reconciles keep their semantics (service deletion /
transfer flows rely on them).

Assignment gate (2026-12-11): a non-sudo admin (representative) may
create a client on — or move a client to — ONLY a service assigned to
them (``service_admins`` link). The dashboard already filtered the
picker; the API did not check, so a rep could POST any service_id and
provision on a service never assigned to them (proven live on both
the zagros and legacy create paths). Sudo is unaffected. A no-op
service echo on update (target == current) is not a move and stays
allowed, so existing users remain editable if a link is later removed.
"""
from __future__ import annotations

from fastapi import HTTPException

SERVICE_REQUIRED_MESSAGE = (
    "Clients can only be created via a Service: pass service_id "
    "(assign a service to the user). Direct inbound grants "
    "(core_access / proxies / inbounds) are not accepted."
)
DIRECT_GRANT_MESSAGE = (
    "Direct inbound grants are not accepted: inbound access comes "
    "from the user's Service only. Change the service's hosts, or "
    "assign a different service_id."
)
UNASSIGN_MESSAGE = (
    "A service-managed user cannot be unassigned to direct grants: "
    "assign another service_id instead."
)


def _has_grants(mapping) -> bool:
    # proxies={protocol: {}} is still a grant (empty settings = defaults)
    return bool(mapping)


def require_service_for_create(service_id, *, core_access=None,
                               proxies=None, inbounds=None) -> None:
    """Create gate: a service reference is mandatory and direct grants
    are refused even alongside one (they would widen access beyond
    the service)."""
    if core_access is not None or _has_grants(proxies) \
            or _has_grants(inbounds):
        raise HTTPException(422, DIRECT_GRANT_MESSAGE)
    if service_id is None:
        raise HTTPException(422, SERVICE_REQUIRED_MESSAGE)


def reject_direct_grant_update(*, core_access=None, proxies=None,
                               inbounds=None) -> None:
    """Update gate: no direct grant changes through the API. Non-grant
    edits (limits, status, expiry…) stay open for every user,
    grandfathered ones included."""
    if core_access is not None or _has_grants(proxies) \
            or _has_grants(inbounds):
        raise HTTPException(422, DIRECT_GRANT_MESSAGE)


def reject_service_unassign(current_service_id, target_service_id,
                            *, service_change: bool) -> None:
    if service_change and current_service_id is not None \
            and not target_service_id:
        raise HTTPException(422, UNASSIGN_MESSAGE)


NOT_ASSIGNED_MESSAGE = (
    "Service is not assigned to your account: a representative can "
    "only create or move clients on services assigned to them. "
    "Ask the owner to assign this service first."
)


def require_service_assigned(service_id, *, is_sudo, admin_id,
                             session_factory=None,
                             current_service_id=None) -> None:
    """Assignment gate: non-sudo callers need a service_admins link.

    Fail-closed: no runtime/session factory, no admin row, or no link
    all refuse (403) for a non-sudo caller naming a service. Sudo and
    service-less calls pass; an unchanged service on update passes
    (not a move — existing users stay editable)."""
    if service_id is None or is_sudo:
        return
    try:
        target = int(service_id)
    except (TypeError, ValueError):
        raise HTTPException(422, "service_id must be an integer")
    if current_service_id is not None \
            and int(current_service_id) == target:
        return
    sf = session_factory
    if sf is None:
        from app.platform import services as _svc
        sf = _svc.platform_session_factory()
    if sf is None or admin_id is None:
        raise HTTPException(403, NOT_ASSIGNED_MESSAGE)
    from app.platform import services as _svc
    if target not in _svc.admin_service_ids(sf, int(admin_id)):
        raise HTTPException(403, NOT_ASSIGNED_MESSAGE)
