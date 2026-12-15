"""Over-Panel gap programme API — registered on the sudo admin router.

Placement mirrors the tidy map the operator approved: subscription design under
/subscription-design (Subscriptions tab), section domains under
/section-domains (Settings), watchdog/geo/BBR/speedtest under
/server-tools (Cores tab), gaming under /gaming (گیمینگ tab),
database under /database (Settings), anti-spoof under /security.
Auto-ban keeps its existing /security/ip-limit + /security/ip-bans.
"""
from __future__ import annotations

import asyncio

from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError

from app.platform import overpanel as op
from app.platform.routers import get_runtime, zagros_admin_router


def _422(exc: Exception) -> HTTPException:
    if isinstance(exc, ValidationError):
        msgs = "; ".join(str(e.get("msg", "")) for e in exc.errors())
        return HTTPException(422, msgs or str(exc))
    return HTTPException(422, str(exc))


# ---- 1. subscription design + reseller branding -------------------- #

@zagros_admin_router.get("/subscription-design")
async def get_subscription_design(runtime=Depends(get_runtime)):
    design = await asyncio.to_thread(op.load_design, runtime)
    branding = await asyncio.to_thread(op.load_reseller_branding, runtime)
    return {"design": design.model_dump(mode="json"),
            "reseller_branding": branding}


@zagros_admin_router.put("/subscription-design")
async def put_subscription_design(body: dict, runtime=Depends(get_runtime)):
    try:
        design = op.SubDesign.model_validate(body or {})
    except ValidationError as exc:
        raise _422(exc) from exc
    saved = await asyncio.to_thread(op.save_design, runtime, design)
    return {"design": saved.model_dump(mode="json")}


@zagros_admin_router.post("/subscription-design/preview")
async def preview_subscription_design(body: dict,
                                      runtime=Depends(get_runtime)):
    try:
        design = op.SubDesign.model_validate(body or {})
    except ValidationError as exc:
        raise _422(exc) from exc
    return HTMLResponse(op.design_preview_html(design))


@zagros_admin_router.put("/subscription-design/reseller/{admin_id}")
async def put_reseller_branding(admin_id: int, body: dict,
                                runtime=Depends(get_runtime)):
    try:
        design = (None if (body or {}).get("clear")
                  else op.SubDesign.model_validate(body or {}))
    except ValidationError as exc:
        raise _422(exc) from exc
    rows = await asyncio.to_thread(
        op.save_reseller_branding, runtime, admin_id, design)
    return {"reseller_branding": rows}


# ---- 2. per-section domains + IP certificate ----------------------- #

@zagros_admin_router.get("/section-domains")
async def get_section_domains(runtime=Depends(get_runtime)):
    return await asyncio.to_thread(op.section_domains_view, runtime)


@zagros_admin_router.put("/section-domains")
async def put_section_domains(body: dict, runtime=Depends(get_runtime)):
    try:
        value = op.SectionDomains.model_validate(body or {})
    except ValidationError as exc:
        raise _422(exc) from exc
    await asyncio.to_thread(op.save_section_domains, runtime, value)
    return await asyncio.to_thread(op.section_domains_view, runtime)


@zagros_admin_router.post("/section-domains/check")
async def check_section_domain(body: dict, runtime=Depends(get_runtime)):
    from app.platform import domain_ssl
    domain = str((body or {}).get("domain") or "")
    if domain.startswith("*."):
        return {"domain": domain, "ok": None, "code": "wildcard_dns01",
                "message_fa": "دامنهٔ ستاره‌دار با DNS-01 صادر می‌شود؛ "
                              "از صفحهٔ «گواهی‌ها» با ارائه‌دهندهٔ DNS "
                              "(مثل Cloudflare) اقدام کنید.",
                "guidance_fa": ""}
    try:
        return await asyncio.to_thread(domain_ssl.check_dns, domain)
    except Exception as exc:  # noqa: BLE001 — Persian verdict surface
        raise HTTPException(422, getattr(exc, "message_fa", str(exc))) from exc


@zagros_admin_router.post("/certificates/ip")
async def issue_ip_cert(body: dict, runtime=Depends(get_runtime)):
    data = body or {}
    try:
        return await asyncio.to_thread(
            op.issue_ip_certificate, runtime, str(data.get("ip") or ""),
            email=data.get("email") or None,
            staging=bool(data.get("staging")))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(422, str(exc)) from exc


# ---- 4. server tools: watchdog / geo / BBR / speedtest ------------- #

@zagros_admin_router.get("/server-tools")
async def server_tools(runtime=Depends(get_runtime)):
    return {
        "watchdog": await asyncio.to_thread(op.load_watchdog, runtime),
        "geo": await asyncio.to_thread(op.load_geo_schedule, runtime),
        "bbr": await asyncio.to_thread(op.bbr_status, runtime),
    }


@zagros_admin_router.put("/server-tools/watchdog")
async def put_watchdog(body: dict, runtime=Depends(get_runtime)):
    return await asyncio.to_thread(op.save_watchdog, runtime, body or {})


@zagros_admin_router.post("/server-tools/watchdog/run")
async def run_watchdog(runtime=Depends(get_runtime)):
    return await op.watchdog_once(runtime, force=True)


@zagros_admin_router.put("/server-tools/geo")
async def put_geo(body: dict, runtime=Depends(get_runtime)):
    return await asyncio.to_thread(op.save_geo_schedule, runtime, body or {})


@zagros_admin_router.post("/server-tools/geo/update")
async def update_geo(runtime=Depends(get_runtime)):
    return await asyncio.to_thread(op.geo_update, runtime)


@zagros_admin_router.post("/server-tools/bbr")
async def post_bbr(body: dict, runtime=Depends(get_runtime)):
    try:
        return await asyncio.to_thread(
            op.set_bbr, runtime, bool((body or {}).get("enabled")))
    except RuntimeError as exc:
        raise HTTPException(422, str(exc)) from exc


@zagros_admin_router.post("/server-tools/speedtest")
async def post_speedtest(body: dict | None = None,
                         runtime=Depends(get_runtime)):
    data = body or {}
    try:
        return await asyncio.to_thread(
            op.speedtest,
            download_bytes=max(1_000_000, min(100_000_000, int(
                data.get("download_bytes") or 25_000_000))),
            upload_bytes=max(1_000_000, min(50_000_000, int(
                data.get("upload_bytes") or 10_000_000))))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"اسپیدتست ناموفق بود: {exc}") from exc


# ---- 6. database (optional PostgreSQL) ----------------------------- #

@zagros_admin_router.get("/database")
async def database_info(runtime=Depends(get_runtime)):
    return await asyncio.to_thread(op.database_status, runtime)


@zagros_admin_router.post("/database/migrate")
async def database_migrate(body: dict, runtime=Depends(get_runtime)):
    """SQLite→PostgreSQL copy. Target URL (with password) is used once,
    never stored and never logged."""
    data = body or {}
    target = str(data.get("target_url") or "").strip()
    if not target:
        raise HTTPException(422, "آدرس دیتابیس مقصد (PostgreSQL) لازم است")
    if not target.startswith(("postgresql", "postgres")):
        raise HTTPException(422, "مقصد باید PostgreSQL باشد")
    source = str(data.get("source_url") or "").strip()
    if not source:
        # current panel database
        try:
            with runtime.session_factory() as session:
                source = str(session.bind.url)  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(500, f"مبدأ مشخص نشد: {exc}") from exc
    try:
        return await asyncio.to_thread(
            op.migrate_database, source, target,
            confirm=bool(data.get("confirm")))
    except Exception as exc:  # noqa: BLE001 — mask any credential echo
        import re
        msg = re.sub(r"://[^@\s]*@", "://***@", str(exc))
        raise HTTPException(422, msg[:600]) from exc


# ---- 7. gaming studio ---------------------------------------------- #

@zagros_admin_router.get("/gaming")
async def gaming(runtime=Depends(get_runtime)):
    return await op.gaming_overview(runtime)


@zagros_admin_router.put("/gaming")
async def put_gaming(body: dict, runtime=Depends(get_runtime)):
    try:
        return await asyncio.to_thread(op.save_gaming, runtime, body or {})
    except ValidationError as exc:
        raise _422(exc) from exc


@zagros_admin_router.post("/gaming/test")
async def gaming_test(body: dict | None = None,
                      runtime=Depends(get_runtime)):
    servers = (body or {}).get("servers")
    try:
        return await asyncio.to_thread(op.gaming_test, runtime, servers)
    except ValidationError as exc:
        raise _422(exc) from exc


# ---- 9. anti-spoofing egress (DEFAULT OFF) -------------------------- #

@zagros_admin_router.get("/security/antispoof")
async def get_antispoof(runtime=Depends(get_runtime)):
    return await asyncio.to_thread(op.antispoof_status, runtime)


@zagros_admin_router.put("/security/antispoof")
async def put_antispoof(body: dict, request: Request,
                        runtime=Depends(get_runtime)):
    data = body or {}
    try:
        return await asyncio.to_thread(
            op.set_antispoof, runtime, bool(data.get("enabled")),
            data.get("allow_extra"))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(422, str(exc)) from exc
