"""Fresh-install completeness — the default service must actually deliver.

Audit finding (Rebecca migration, item 2): on a fresh install the default
service's subscription was half-empty — the Xray inbound was only a
"candidate" host, MTProto/Mieru/TrustTunnel rendered "temporarily
unavailable" because ``advertise_host`` was never filled, and sing-box /
SoftEther had no inbound at all. A migrant's first test user proved the
panel broken before proving anything else.

Fresh-install ruling (operator decision, 11 Dec): a fresh panel ships with ONLY the
built-in Xray core installed; every other core is installed on demand
from the Cores tab catalog (with Persian guidance, see
``app/platform/core_guide.py``). This reconciler therefore delivers
Xray on a fresh install, and when the operator later installs another
core it binds + delivers that core automatically (item-2 behaviour).

This reconciler runs at boot and after a core install/enable. For every
installed + enabled core it, ONCE per core (marker in the settings KV):

1. fills a blank/loopback-placeholder ``advertise_host`` from the server's
   public IP (skipped when a subscription URL prefix already names the
   public host — filling the IP would override the operator's domain);
2. creates a default inbound when the core has none (driver-declared
   defaults, plus sing-box/SoftEther which declare none);
3. binds one inbound of the core into the ``default`` service (creating
   that service only when no service exists yet, or completing the
   existing one) and refreshes its members through the §1.2 funnel.

Safety on existing installs: the per-core marker means an operator who
unbinds the core from the default service is never overridden on the
next boot; a core left with NO inbound gets its default recreated (that
is the completeness guarantee — disable the core to opt out). A core that cannot be made
deliverable (no default inbound shape, apply refused, no public IP) is
reported as a clear warning — in the log, in the persisted report
(``GET /api/zagros/fresh-install``) and in the install response — never
silently skipped, and never marked done, so a later boot/install retries.
"""
from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_SERVICE_NAME = "default"
_MARKER_KEY = "fresh_install.v1"
_REPORT_KEY = "fresh_install.report.v1"

_LOOPBACK = {"", "127.0.0.1", "localhost", "::1", "0.0.0.0", "::"}


def _default_spec(core_id: str, driver: Any) -> dict[str, Any] | None:
    """Wizard spec for a core with NO inbound, or None when this core has
    no honest default shape (the caller then warns instead of inventing)."""
    settings = getattr(driver, "settings", {}) or {}
    if core_id == "sing-box":
        ports = settings.get("ports") or {}
        return {"tag": "sing-box-vless", "protocol": "vless",
                "listen": "0.0.0.0", "port": int(ports.get("vless") or 10001),
                "settings": {"transport": "tcp", "security": "none"}}
    if core_id == "softether":
        # Native SoftEther: no PSK to invent, no 443 to fight OpenConnect
        # for. The operator can add L2TP/SSTP from the wizard afterwards.
        return {"tag": "softether", "protocol": "softether",
                "listen": "0.0.0.0",
                "port": int(settings.get("native_port") or 5555),
                "settings": {}}
    defaults = (getattr(driver.metadata, "default_settings", {}) or {}
                ).get("inbounds") or []
    for entry in defaults:
        if not isinstance(entry, dict) or not entry.get("tag") \
                or not entry.get("protocol") or not entry.get("port"):
            continue
        spec = {"tag": str(entry["tag"]), "protocol": str(entry["protocol"]),
                "listen": str(entry.get("listen") or "0.0.0.0"),
                "port": int(entry["port"]),
                "settings": {k: v for k, v in entry.items()
                             if k not in ("tag", "protocol", "listen", "port")}}
        return spec
    return None


async def _public_ip(runtime) -> str:
    """Server public IP: env override, then the cached value, then detect.
    Returns "" when detection only finds loopback (NAT/dev) — the caller
    warns instead of advertising 127.0.0.1 to subscribers."""
    env = (os.environ.get("ZAGROS_PUBLIC_IP") or "").strip()
    if env and env not in _LOOPBACK:
        return env
    try:
        cached = await runtime.kv.get_value("fresh_install.public_ip")
    except Exception:  # noqa: BLE001 — cache is an optimization
        cached = None
    if cached and str(cached) not in _LOOPBACK:
        return str(cached)

    def _detect() -> str:
        from app.utils.system import get_public_ip

        return str(get_public_ip() or "")

    try:
        ip = await asyncio.to_thread(_detect)
    except Exception as exc:  # noqa: BLE001
        logger.warning("fresh-install: public IP detection failed: %s", exc)
        return ""
    if ip in _LOOPBACK:
        return ""
    try:
        await runtime.kv.set_value("fresh_install.public_ip", ip)
    except Exception:  # noqa: BLE001
        pass
    return ip


async def _configured_public_host(runtime) -> str:
    """The operator-configured subscription host, if any. When set, blank
    advertise_host already resolves through the delivery context and
    filling the raw IP would silently override their domain."""
    try:
        settings = await runtime.portal_settings.get_portal_settings()
    except Exception:  # noqa: BLE001
        return ""
    for value in (getattr(settings, "qr_base_url", None),
                  getattr(settings, "subscription_url_prefix", None),
                  getattr(settings, "public_domain", None)):
        if value and str(value).strip():
            return str(value).strip()
    return ""


def _refresh_members(service_id: int) -> None:
    from app.db import GetDB, crud
    from app.db.models import User

    with GetDB() as db:
        users = db.query(User).filter(User.service_id == service_id).all()
        for user in users:
            if getattr(user.status, "value", user.status) == "deleted":
                continue
            crud.set_user_service(db, user, service_id)


async def reconcile_fresh_install(runtime, *, only_core: str | None = None,
                                  public_ip: str | None = None) -> dict:
    """Converge default-service delivery. Idempotent; see module docstring.

    Returns (and persists) a report: per-core status + warnings. Never
    raises — a completeness failure must not block panel boot; it warns.
    """
    from app.platform import services as svc
    from app.platform.inbounds import catalog as build_catalog

    report: dict[str, Any] = {"cores": {}, "warnings": []}

    def warn(core_id: str, message: str) -> None:
        text = f"{core_id}: {message}"
        report["warnings"].append(text)
        logger.warning("fresh-install: %s", text)

    try:
        marker = await runtime.kv.get_value(_MARKER_KEY) or {}
    except Exception:  # noqa: BLE001
        marker = {}
    if not isinstance(marker, dict):
        marker = {}
    done: dict[str, Any] = dict(marker.get("cores") or {})

    manager = runtime.core_manager
    core_ids = [c for c in manager.list_cores()
                if only_core is None or c == only_core]
    # Built-in xray is attached to the manager too; when it is not (minimal
    # boots) the legacy catalog group still names it.
    if only_core is None and "xray" not in core_ids:
        core_ids = ["xray", *core_ids]

    configured_host = await _configured_public_host(runtime)
    ip = public_ip if public_ip is not None else None  # lazy: detect on need

    async def need_ip() -> str:
        nonlocal ip
        if ip is None:
            ip = await _public_ip(runtime)
        return ip

    # ---- default service: complete it, or create it on a fresh panel ----
    sf = runtime.session_factory
    service = await asyncio.to_thread(
        svc.find_service_by_name, sf, DEFAULT_SERVICE_NAME)
    if service is None:
        _rows, total = await asyncio.to_thread(svc.list_services, sf)
        if total == 0 and not marker.get("service_created"):
            service = await asyncio.to_thread(
                svc.create_service, sf, name=DEFAULT_SERVICE_NAME,
                description="Default service", usage_coefficient=1.0)
            marker["service_created"] = True
            report["service_created"] = service["id"]
            logger.info("fresh-install: created default service #%s",
                        service["id"])
        elif total > 0:
            report["warnings"].append(
                "no 'default' service exists and other services do — "
                "leaving service composition to the operator")
            logger.warning("fresh-install: %s", report["warnings"][-1])
    service_id = service["id"] if service else None
    members: list[tuple[int, int]] = []
    represented: set[str] = set()
    if service_id is not None:
        existing = await asyncio.to_thread(svc.service_rhosts, sf, service_id)
        members = [(m["rhost"]["id"], m["sort"]) for m in existing]
        represented = {m["rhost"]["core_id"] for m in existing}
    next_sort = (max((s for _i, s in members), default=-1) + 1)
    bound_changed = False
    needs_refresh = False

    groups = {g.core_id: g for g in await build_catalog(runtime)}

    for core_id in core_ids:
        status: dict[str, Any] = {}
        report["cores"][core_id] = status
        if core_id != "xray" and not manager.is_enabled(core_id):
            status["state"] = "disabled — skipped"
            continue
        driver = None
        if core_id in manager.list_cores():
            try:
                driver = manager.get(core_id)
            except Exception:  # noqa: BLE001
                driver = None

        # ---- 1. advertise_host ---------------------------------------- #
        if driver is not None and "advertise_host" in (driver.settings or {}):
            current = str(driver.settings.get("advertise_host") or "").strip()
            if current.lower() in _LOOPBACK and not driver.settings.get(
                    "allow_loopback_advertise"):
                if configured_host:
                    status["advertise_host"] = (
                        f"blank, resolves via configured host {configured_host}")
                else:
                    addr = await need_ip()
                    if addr:
                        driver.settings["advertise_host"] = addr
                        try:
                            await manager.persist_settings(core_id)
                            status["advertise_host"] = f"filled {addr}"
                            logger.info(
                                "fresh-install: %s advertise_host := %s",
                                core_id, addr)
                        except Exception as exc:  # noqa: BLE001
                            warn(core_id, f"advertise_host fill not persisted: {exc}")
                    else:
                        warn(core_id, "advertise_host is blank and no public "
                                      "IP could be detected — set "
                                      "advertise_host in the core settings "
                                      "or clients get no dialable address")
            else:
                status["advertise_host"] = current or "blank (loopback allowed)"

        # ---- 2. default inbound --------------------------------------- #
        group = groups.get(core_id)
        inbounds = list(group.inbounds) if group else []
        if not inbounds:
            # A missing inbound is always recreated: a half-applied
            # creation (daemon refused mid-sequence) must not strand the
            # core undeliverable forever. Unbinding from the default
            # service is respected below; disabling the core is the
            # operator's opt-out from having a default inbound.
            spec = _default_spec(core_id, driver) if driver is not None else None
            if spec is None:
                warn(core_id, "has no inbound and no default inbound shape — "
                              "create one in Inbounds, then bind it to the "
                              "default service")
                status["inbound"] = "missing — no default shape"
                continue
            # Port already served by another core's inbound ON THE SAME
            # TRANSPORT? Pick a free one instead of failing the apply.
            # (transport, port) is the claim key: TCP 443 (telegram-web)
            # must not block UDP 443 (Hysteria2) — the old port-only set
            # reverted hy2 to 8443. Softether's native listener is not
            # in the catalog, so it never self-collides here.
            from app.cores.hostports import transports_for_protocol

            taken = {(t, i.port) for g in groups.values()
                     if g.core_id != core_id
                     for i in g.inbounds if i.port
                     for t in transports_for_protocol(i.protocol)}
            spec_transports = transports_for_protocol(
                str(spec.get("protocol") or ""))
            if any((t, spec["port"]) in taken for t in spec_transports):
                from app.studio.ports import suggest_port

                same_transport = {p for (t, p) in taken
                                  if t in spec_transports}
                spec = {**spec, "port": suggest_port(same_transport)}
            try:
                from app.studio.service import InboundSpec

                async def _materialize(doc, _cid=core_id):
                    await manager.apply_studio_document(_cid, doc)

                result = await runtime.studio.wizard_create(
                    driver, InboundSpec(**spec), _materialize)
                if not result.valid:
                    raise RuntimeError("; ".join(result.errors))
            except Exception as exc:  # noqa: BLE001 — warn, retry next boot
                warn(core_id, f"default inbound '{spec['tag']}' could not be "
                              f"created: {exc}")
                status["inbound"] = f"creation failed: {exc}"
                continue
            status["inbound"] = f"created {spec['tag']} :{spec['port']}"
            needs_refresh = True  # members gain this core's grant
            logger.info("fresh-install: %s %s", core_id, status["inbound"])
            groups = {g.core_id: g for g in await build_catalog(runtime)}
            group = groups.get(core_id)
            inbounds = list(group.inbounds) if group else []
            if not inbounds:
                warn(core_id, "default inbound was created but does not "
                              "appear in the catalog — not deliverable yet")
                continue
        else:
            status["inbound"] = ", ".join(
                f"{i.tag} :{i.port}" for i in inbounds)

        # ---- 3. bind into the default service -------------------------- #
        if service_id is None:
            status["service"] = "no default service — not bound"
            continue
        if core_id in represented:
            status["service"] = "already in default service"
            done.setdefault(core_id, {"bound": True})
            continue
        if core_id in done:
            status["service"] = "not bound (operator unbound it; left alone)"
            continue
        # One inbound per core: prefer the driver's declared default tag.
        spec = _default_spec(core_id, driver) if driver is not None else None
        chosen = next((i for i in inbounds
                       if spec and i.tag == spec["tag"]), inbounds[0])
        try:
            if core_id == "xray":
                rhost = await asyncio.to_thread(
                    _bind_legacy_host, runtime, chosen.tag)
            else:
                from app.portal.hostengine import reconcile_default_hosts

                await reconcile_default_hosts(
                    runtime.core_hosts, core_id, [i.tag for i in inbounds])
                rhost = await asyncio.to_thread(
                    _bind_core_host, runtime, core_id, chosen.tag)
        except Exception as exc:  # noqa: BLE001
            warn(core_id, f"could not bind inbound '{chosen.tag}' into the "
                          f"default service: {exc}")
            status["service"] = f"bind failed: {exc}"
            continue
        if rhost is None:
            warn(core_id, f"no host row for inbound '{chosen.tag}' — cannot "
                          "bind it into the default service")
            status["service"] = "no host row"
            continue
        members.append((rhost["id"], next_sort))
        next_sort += 1
        represented.add(core_id)
        bound_changed = True
        done[core_id] = {"bound": True, "tag": chosen.tag}
        status["service"] = f"bound {chosen.tag} into default service"
        logger.info("fresh-install: %s %s", core_id, status["service"])

    if bound_changed and service_id is not None:
        await asyncio.to_thread(
            svc.replace_service_hosts, sf, service_id, members)
    if (bound_changed or needs_refresh) and service_id is not None:
        try:
            await asyncio.to_thread(_refresh_members, service_id)
            report["members_refreshed"] = True
        except Exception as exc:  # noqa: BLE001 — binding stands; warn
            warn("default-service",
                 f"members could not be refreshed after binding: {exc}")

    marker["cores"] = done
    try:
        await runtime.kv.set_value(_MARKER_KEY, marker)
        await runtime.kv.set_value(_REPORT_KEY, report)
    except Exception as exc:  # noqa: BLE001
        logger.warning("fresh-install: marker/report not persisted: %s", exc)
    if report["warnings"]:
        logger.warning("fresh-install: %d warning(s): %s",
                       len(report["warnings"]), "; ".join(report["warnings"]))
    return report


def _bind_core_host(runtime, core_id: str, tag: str) -> dict | None:
    """Wrap the core's default Host Settings row for ``tag`` as an rhost."""
    from sqlalchemy import select

    from app.persistence.models import CoreHostModel
    from app.platform import services as svc

    sf = runtime.session_factory
    with sf() as s:
        rows = s.execute(select(CoreHostModel).where(
            CoreHostModel.core_id == core_id,
            CoreHostModel.inbound_tag == tag).order_by(
            CoreHostModel.sort, CoreHostModel.id)).scalars().all()
        if not rows:
            return None
        host_id = rows[0].id
    return svc.bind_rhost(sf, core_id=core_id, core_host_id=host_id)


def _bind_legacy_host(runtime, tag: str) -> dict | None:
    """Wrap the legacy xray ProxyHost for ``tag`` (seeding the default host
    row first when the inbound exists but nobody ever gave it a host)."""
    from app.db import GetDB, crud
    from app.db.models import ProxyHost
    from app.platform import services as svc

    with GetDB() as db:
        host = db.query(ProxyHost).filter(
            ProxyHost.inbound_tag == tag,
            ProxyHost.is_disabled.is_(False)).first()
        if host is None:
            inbound = crud.get_or_create_inbound(db, tag)
            host = db.query(ProxyHost).filter(
                ProxyHost.inbound_tag == tag).first()
            if host is None:
                return None
        host_id = host.id
    return svc.bind_rhost(runtime.session_factory, core_id="xray",
                          legacy_host_id=host_id)


async def fresh_install_report(runtime) -> dict:
    """The persisted report of the last reconcile ({} before the first)."""
    try:
        return await runtime.kv.get_value(_REPORT_KEY) or {}
    except Exception:  # noqa: BLE001
        return {}
