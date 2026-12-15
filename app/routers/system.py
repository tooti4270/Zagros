from typing import Dict, List, Union

from fastapi import APIRouter, Depends, HTTPException

from app import __version__, xray
from app.db import Session, crud, get_db
from app.models.admin import Admin
from app.models.proxy import ProxyHost, ProxyInbound, ProxyTypes
from app.models.system import SystemStats
from app.models.user import UserStatus
from app.utils import responses
from app.utils.system import cpu_usage, disk_usage, memory_usage, realtime_bandwidth

router = APIRouter(tags=["System"], prefix="/api", responses={401: responses._401})


def journal_traffic_totals(db: Session, admin_id: int | None) -> tuple[int, int] | None:
    """Thin alias — the implementation lives with the other journal
    aggregates in ``app.platform.statistics`` (light to import/test)."""
    from app.platform.statistics import journal_traffic_totals as _impl

    return _impl(db, admin_id)


@router.get("/system", response_model=SystemStats)
def get_system_stats(
    db: Session = Depends(get_db), admin: Admin = Depends(Admin.get_current)
):
    """Fetch system stats including memory, CPU, and user metrics."""
    mem = memory_usage()
    cpu = cpu_usage()
    system = crud.get_system_usage(db)
    dbadmin: Union[Admin, None] = crud.get_admin(db, admin.username)

    total_user = crud.get_users_count(db, admin=dbadmin if not admin.is_sudo else None)
    users_active = crud.get_users_count(
        db, status=UserStatus.active, admin=dbadmin if not admin.is_sudo else None
    )
    users_disabled = crud.get_users_count(
        db, status=UserStatus.disabled, admin=dbadmin if not admin.is_sudo else None
    )
    users_on_hold = crud.get_users_count(
        db, status=UserStatus.on_hold, admin=dbadmin if not admin.is_sudo else None
    )
    users_expired = crud.get_users_count(
        db, status=UserStatus.expired, admin=dbadmin if not admin.is_sudo else None
    )
    users_limited = crud.get_users_count(
        db, status=UserStatus.limited, admin=dbadmin if not admin.is_sudo else None
    )
    online_users = crud.count_online_users(db)
    realtime_bandwidth_stats = realtime_bandwidth()
    disk = disk_usage()

    totals = journal_traffic_totals(
        db, None if admin.is_sudo else (dbadmin.id if dbadmin else -1))
    if totals is None:
        # Legacy-only database: the old Xray-only row is all there is.
        totals = (int(system.uplink or 0) if system else 0,
                  int(system.downlink or 0) if system else 0)
    incoming_total, outgoing_total = totals

    return SystemStats(
        version=__version__,
        mem_total=mem.total,
        mem_used=mem.used,
        cpu_cores=cpu.cores,
        cpu_usage=cpu.percent,
        total_user=total_user,
        online_users=online_users,
        users_active=users_active,
        users_disabled=users_disabled,
        users_expired=users_expired,
        users_limited=users_limited,
        users_on_hold=users_on_hold,
        incoming_bandwidth=incoming_total,
        outgoing_bandwidth=outgoing_total,
        incoming_bandwidth_speed=realtime_bandwidth_stats.incoming_bytes,
        outgoing_bandwidth_speed=realtime_bandwidth_stats.outgoing_bytes,
        disk_total=disk.total,
        disk_used=disk.used,
        total_traffic=incoming_total + outgoing_total,
    )


@router.get("/inbounds", response_model=Dict[ProxyTypes, List[ProxyInbound]])
def get_inbounds(admin: Admin = Depends(Admin.get_current)):
    """Retrieve inbound configurations grouped by protocol.

    Bug hunt §1 M4 (read half, Block C C-6): a non-sudo admin's inbound
    allow-list applies here exactly as on the mirrored
    ``GET /zagros/inbounds`` surface — a restricted reseller must not
    enumerate inbound tags they may not grant. Protocols left with no
    visible inbound are dropped, mirroring the platform surface's
    empty-group rule.
    """
    inbounds = xray.config.inbounds_by_protocol
    if admin.is_sudo:
        return inbounds
    from app import admin_permissions as _ap

    allowed = _ap.allowed_inbounds(admin.permissions)
    if allowed is None:
        return inbounds
    allowed_set = set(allowed)
    return {
        protocol: [inbound for inbound in rows
                   if getattr(inbound, "tag", None) in allowed_set]
        for protocol, rows in inbounds.items()
        if any(getattr(inbound, "tag", None) in allowed_set
               for inbound in rows)
    }


@router.get(
    "/hosts", response_model=Dict[str, List[ProxyHost]], responses={403: responses._403}
)
def get_hosts(
    db: Session = Depends(get_db), admin: Admin = Depends(Admin.check_sudo_admin)
):
    """Get a list of proxy hosts grouped by inbound tag."""
    hosts = {tag: crud.get_hosts(db, tag) for tag in xray.config.inbounds_by_tag}
    return hosts


@router.put(
    "/hosts", response_model=Dict[str, List[ProxyHost]], responses={403: responses._403}
)
def modify_hosts(
    modified_hosts: Dict[str, List[ProxyHost]],
    db: Session = Depends(get_db),
    admin: Admin = Depends(Admin.check_sudo_admin),
):
    """Modify proxy hosts and update the configuration."""
    for inbound_tag in modified_hosts:
        if inbound_tag not in xray.config.inbounds_by_tag:
            raise HTTPException(
                status_code=400, detail=f"Inbound {inbound_tag} doesn't exist"
            )

    for inbound_tag, hosts in modified_hosts.items():
        crud.update_hosts(db, inbound_tag, hosts)

    xray.hosts.update()

    return {tag: crud.get_hosts(db, tag) for tag in xray.config.inbounds_by_tag}
