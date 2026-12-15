"""Zagros panel — HTTP application entry point (lazy).

The FastAPI application is constructed on first attribute access
(:pep:`562`) so lightweight entry points — Alembic's env, the CLI, the
multicore subsystem, tests — can import subpackages (``app.cores``,
``app.persistence``, ``app.portal`` ...) without pulling the entire HTTP
stack (fastapi/apscheduler/xray singletons) into their interpreter.
"""
import asyncio
import logging
import time

__version__ = "1.1.3"


_building = False


def _ensure_scheduler():
    """Return the process-wide APScheduler instance, creating it on demand.

    The scheduler is intentionally independent from the FastAPI app build:
    legacy modules (``app.utils.system``, ``app.jobs.*``) touch
    ``from app import scheduler`` at import time, and those imports can be
    reached from inside a partially-imported ``app.db.models``. If touching
    the scheduler built the whole app, job modules would then try to import
    model classes from the partially-initialised module and crash — the
    classic circular-import landmine. A bare ``BackgroundScheduler`` has no
    app-level dependencies, so constructing it is always safe.
    """
    if "scheduler" not in globals():
        from apscheduler.schedulers.background import BackgroundScheduler

        globals()["scheduler"] = BackgroundScheduler(
            # §2 M1: APScheduler's own default (1) — at 20, a slow job
            # (e.g. webhook delivery) ran many instances concurrently
            # and double-sent from shared queues. Jobs that may overlap
            # must opt in explicitly.
            {"apscheduler.job_defaults.max_instances": 1}, timezone="UTC"
        )
    return globals()["scheduler"]


def _build_app():
    global _building
    # Legacy sub-packages do `from app import app/scheduler` at their own
    # import time; they must see REAL attributes (PEP-562 __getattr__ is only
    # invoked for *missing* attributes), so construct + preseed first and
    # guard against re-entrant builds (circular legacy imports).
    if "app" in globals() and "scheduler" in globals():
        return globals()["app"], globals()["scheduler"]
    if _building:
        raise RuntimeError(
            "re-entrant Zagros app build aborted (circular legacy import); "
            "attributes app/scheduler are preseeded before sub-imports, "
            "so this should never happen — report it."
        )
    _building = True
    try:
        return _build_app_inner()
    finally:
        _building = False


def _build_app_inner():
    from fastapi import FastAPI, Request, status
    from fastapi.encoders import jsonable_encoder
    from fastapi.exceptions import RequestValidationError
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.middleware.trustedhost import TrustedHostMiddleware
    from fastapi.responses import JSONResponse
    from fastapi.routing import APIRoute

    from config import (
        ALLOWED_ORIGINS, DOCS, TRUSTED_HOSTS,
        ZAGROS_HSTS, ZAGROS_REDIRECT_HTTP_TO_HTTPS,
    )

    app = FastAPI(
        title="Zagros API",
        description="Zagros — Enterprise Multi-Core VPN Management Platform",
        version=__version__,
        docs_url="/docs" if DOCS else None,
        redoc_url="/redoc" if DOCS else None,
    )

    scheduler = _ensure_scheduler()  # single process-wide instance

    from app.utils.http_gzip import PanelGZipMiddleware
    from app.utils.security_headers import (
        apply_security_headers, sanitize_cors_origins)

    # "*" + allow_credentials would reflect any origin with credentials
    # allowed — never honour a wildcard entry, whatever the .env says.
    cors_origins, cors_wildcard_dropped = sanitize_cors_origins(ALLOWED_ORIGINS)
    if cors_wildcard_dropped:
        logging.getLogger("uvicorn.error").warning(
            "ALLOWED_ORIGINS contains '*': ignored — list trusted origins "
            "explicitly (wildcard CORS with credentials is unsafe)")

    app.add_middleware(PanelGZipMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    # Host-header allow-list stays opt-in: with an empty TRUSTED_HOSTS the
    # middleware is simply not installed (zero behavior change).
    if TRUSTED_HOSTS:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=TRUSTED_HOSTS)

    @app.middleware("http")
    async def panel_network_headers(request: Request, call_next):
        if ZAGROS_REDIRECT_HTTP_TO_HTTPS and request.url.scheme != "https":
            from fastapi.responses import RedirectResponse

            redirect = RedirectResponse(
                str(request.url.replace(scheme="https")), status_code=308)
            apply_security_headers(
                redirect.headers, request.url.scheme, request.url.path,
                hsts_include_subdomains=ZAGROS_HSTS)
            return redirect
        response = await call_next(request)
        if response.status_code >= 500:
            # Feed the operator alert bot (Settings → alert bot): one
            # in-memory note per 5xx, drained by its 60 s check tick.
            # Path is reduced inside note_panel_error; never any body,
            # header or query data.
            try:
                from app.platform.alert_bot import note_panel_error

                note_panel_error(response.status_code, request.url.path)
            except Exception:  # noqa: BLE001 - alerting must never break a request
                pass
            # Rebecca Errors page: persist the 5xx for the Activity page.
            try:
                runtime = getattr(request.app.state, "zagros", None)
                if runtime is not None:
                    from app.platform.activity_api import record_request_error

                    await record_request_error(
                        runtime, method=request.method,
                        path=request.url.path,
                        status=response.status_code)
            except Exception:  # noqa: BLE001
                pass
        # Baseline security headers on EVERY response (dashboard, API,
        # subscription, errors). HSTS rides every HTTPS response;
        # ZAGROS_HSTS=true additionally pins subdomains.
        apply_security_headers(
            response.headers, request.url.scheme, request.url.path,
            hsts_include_subdomains=ZAGROS_HSTS)
        return response

    # Preseed BEFORE importing the legacy sub-packages (dashboard, jobs,
    # routers, telegram): they execute `from app import app` / `from app
    # import scheduler` at import time and must find real attributes,
    # otherwise a second nested _build_app() call would crash on partially
    # initialised modules (import cycle).
    globals()["app"] = app
    globals()["scheduler"] = scheduler

    from app import dashboard, jobs, routers, telegram  # noqa: F401
    from app.routers import api_router

    app.include_router(api_router)

    # ------------------------------------------------------------------ #
    # Zagros product layer: subscription portal, client (app) API,       #
    # Config Studio and the admin dashboard snapshot API.                #
    #                                                                    #
    # The runtime is optional-by-design: if the environment is not       #
    # configured yet (missing ZAGROS_SECRET_KEY, schema not migrated via #
    # `alembic upgrade head`), the panel still boots and every Zagros    #
    # endpoint answers an honest 503 instead of crashing the process.    #
    # ------------------------------------------------------------------ #
    try:
        from app.platform.runtime import PlatformRuntime
        from app.platform.routers import zagros_admin_router, zagros_router
        from app.applicationapi.router import router as application_api_router
        from app.platform import admin_api as _zagros_admin_api  # noqa: F401
        # (registers the unified-dashboard admin endpoints on the same router)
        from app.platform import services_api as _zagros_services_api  # noqa: F401
        from app.platform import users_api as _zagros_users_api  # noqa: F401
        from app.platform import activity_api as _zagros_activity_api  # noqa: F401
        from app.platform import rebecca_gaps as _zagros_rebecca_gaps  # noqa: F401
        from app.platform import sales_panel as _zagros_sales_panel  # noqa: F401
        # (registers the owner-only «پنل فروش» tab backend + pairing)
        # (registers the Rebecca Services endpoints on the same router)
        from app.builder import admin_endpoints as _builder_admin  # noqa: F401
        # (registers the white-label build endpoints on zagros_admin_router)
        from app.builder.worker_router import builder_worker_router

        def _try_build_runtime():
            """Build the runtime, or return the reason it is not available yet."""
            try:
                runtime = PlatformRuntime.from_env()
                runtime.verify_schema()
                return runtime, None
            except Exception as exc:  # noqa: BLE001 - degrade, never crash boot
                return None, exc

        # A managed MySQL/MariaDB container can still be refusing
        # connections while the panel boots. Retry briefly so a cold start
        # does not leave the platform layer switched off until someone
        # restarts the panel by hand. Only TRANSIENT database errors are
        # retried: an incomplete schema or a missing secret is not something
        # time fixes, and sitting through the whole retry budget on it kept
        # uvicorn from binding for a minute on every fresh MySQL/MariaDB
        # install (the installer could not run the migration until the
        # panel answered — a dead lock the timeout broke). SQLite is always
        # ready, so this costs a single attempt there.
        from app.bootwait import build_with_retries

        zagros_runtime, zagros_boot_error = build_with_retries(
            _try_build_runtime, attempts=30, delay=2.0, sleep=time.sleep,
            log=logging.getLogger("uvicorn.error").warning)

        if zagros_runtime is None:
            logging.getLogger("uvicorn.error").critical(
                "Zagros platform runtime disabled: %s "
                "(set ZAGROS_SECRET_KEY and run `alembic upgrade head`)",
                zagros_boot_error)
        else:
            app.state.zagros = zagros_runtime
        # Keep the builder reachable so the request path can recover later:
        # a database that comes back after boot should heal the panel without
        # an operator having to restart it.
        app.state.zagros_builder = _try_build_runtime
        # Register the finite authenticated API before the configurable root
        # subscription catch-all (/{sub_path:path}/{token}). Otherwise a GET
        # such as /api/zagros/settings/api-defaults is interpreted as a bad
        # subscription path and returns the catch-all's 404.
        app.include_router(zagros_admin_router)
        app.include_router(builder_worker_router)
        app.include_router(application_api_router)
        app.include_router(zagros_router)

        async def _zagros_boot_sequence(runtime) -> None:
            """Everything the platform layer must do once it has a runtime.

            Also reached from the request path: when the database is not
            ready at boot the runtime is built lazily on the first request,
            and that recovery has to perform the same work or the panel
            comes up with no cores attached at all.
            """
            await runtime.boot_cores()
            # Sales panel (spec §1.5): restart the separate sales service
            # if the owner enabled it on this server; disabled = no-op.
            try:
                from app.platform import sales_panel as _sales

                _sales.ensure_running()
            except Exception as _exc:  # noqa: BLE001 - never block boot
                logging.getLogger("uvicorn.error").warning(
                    "sales panel auto-start failed: %s", _exc)
            # Converge the optional dedicated subscription listener from
            # SQL desired state. It shares this ASGI app with lifespan off,
            # so schedulers/cores are never started twice.
            try:
                portal_settings = await runtime.portal_settings.get_portal_settings()
                await runtime.subscription_listener.apply(
                    portal_settings, runtime, app)
            except Exception as _exc:  # panel must stay reachable for repair
                logging.getLogger("uvicorn.error").error(
                    "dedicated subscription listener failed: %s", _exc)
            # hand persisted usage baselines back to driver trackers so a
            # panel restart never re-reports whole counters (exactly-once)
            try:
                from app.platform.usage_recorder import restore_baselines

                await restore_baselines(runtime)
            except Exception as _exc:  # noqa: BLE001 - never block boot
                logging.getLogger("uvicorn.error").warning(
                    "usage baseline restore failed: %s", _exc)
            # Only now — cores hydrated/started and tracker baselines
            # restored — may destructive core ops flush usage tails.
            # Enabling earlier (or in hostctl's separate process, which
            # never reaches here) would flush whole cumulative counters
            # from surviving daemons against unrestored trackers.
            try:
                from app.platform.usage_recorder import set_flush_gate_enabled

                set_flush_gate_enabled(True)
            except Exception as _exc:  # noqa: BLE001 - never block boot
                logging.getLogger("uvicorn.error").warning(
                    "usage flush gate enable failed: %s", _exc)
            # Re-prove every node's pairing: the credentials live in the
            # database and survive a restart, but nothing else would
            # notice them again until an operator clicked something.
            # Backgrounded — a node that is slow to answer must not hold
            # up the panel's own boot.
            try:
                import asyncio

                from app.nodes.service import reconnect_all as _reconnect_all

                async def _boot_nodes() -> None:
                    try:
                        report = await _reconnect_all(runtime)
                    except Exception as _inner:  # noqa: BLE001
                        logging.getLogger("uvicorn.error").warning(
                            "node reconnect at boot failed: %s", _inner)
                        return
                    logging.getLogger("uvicorn.error").info(
                        "node reconnect at boot: %d node(s) — %d reachable, "
                        "%d failing", report["checked"],
                        len(report["connected"]) + len(report["paired"]),
                        len(report["failed"]))

                asyncio.create_task(_boot_nodes())
            except Exception as _exc:  # noqa: BLE001 - never block boot
                logging.getLogger("uvicorn.error").warning(
                    "node reconnect at boot could not start: %s", _exc)


        app.state.zagros_boot_sequence = _zagros_boot_sequence

        @app.on_event("startup")
        async def zagros_boot_cores():
            runtime = getattr(app.state, "zagros", None)
            if runtime is not None:
                app.state.zagros_booted = True
                await _zagros_boot_sequence(runtime)

        @app.on_event("shutdown")
        async def zagros_stop_managed_cores():
            runtime = getattr(app.state, "zagros", None)
            if runtime is not None:
                # Drain every live cumulative/session counter before stopping
                # the processes/interfaces that own that generation. The
                # scheduler is paused first and the recorder's process lock
                # waits out an already-running tick.
                try:
                    scheduler.pause()
                    from app.platform.usage_recorder import flush_before_shutdown

                    await flush_before_shutdown(runtime)
                except Exception as _exc:  # noqa: BLE001 — continue teardown
                    logging.getLogger("uvicorn.error").warning(
                        "final usage flush before shutdown failed: %s", _exc)
                try:
                    runtime.bandwidth.stop()
                except Exception as _exc:  # noqa: BLE001
                    logging.getLogger("uvicorn.error").warning(
                        "bandwidth limiter watcher cleanup failed: %s", _exc)
                try:
                    await runtime.subscription_listener.stop()
                except Exception as _exc:  # noqa: BLE001
                    logging.getLogger("uvicorn.error").warning(
                        "subscription listener cleanup failed: %s", _exc)
                # Policy outbounds own additional TUN/WireGuard interfaces,
                # ip rules and nftables state. Tear those down before service
                # inbounds so a replacement image cannot inherit stale marks.
                try:
                    await asyncio.to_thread(runtime.policy_router.stop)
                except Exception as _exc:  # noqa: BLE001 — continue core cleanup
                    logging.getLogger("uvicorn.error").warning(
                        "policy routing cleanup failed: %s", _exc)
                # Host-network processes/interfaces outlive ordinary Python
                # object state. A graceful container replacement must tear
                # them down so the next image cannot inherit stale wg-quick
                # Address/NAT or listener processes. The final flush above
                # already billed every tail, so disable the gate first —
                # stop_all must not re-flush core by core during teardown.
                try:
                    from app.platform.usage_recorder import (
                        set_flush_gate_enabled,
                    )

                    set_flush_gate_enabled(False)
                except Exception as _exc:  # noqa: BLE001 — continue teardown
                    logging.getLogger("uvicorn.error").warning(
                        "usage flush gate disable failed: %s", _exc)
                await runtime.core_manager.stop_all()
    except Exception as exc:  # noqa: BLE001 - import-level failure
        logging.getLogger("uvicorn.error").critical(
            "Zagros product layer unavailable: %s", exc)

    # NOTE: the Zagros ops UI and Config Studio were separate pages in
    # earlier alphas (/zagros/dashboard, /zagros/studio).
    # there is exactly ONE management UI: the unified dashboard SPA served
    # at /dashboard (Config Studio lives inside it as "Advanced Mode").

    for route in app.routes:
        if isinstance(route, APIRoute):
            route.operation_id = route.name

    @app.on_event("startup")
    def on_startup():
        # the legacy xray-only subscription endpoint (/<XRAY_SUBSCRIPTION_PATH>/<token>)
        # was REMOVED — the multi-core portal (/zagros/sub/<token>) is the
        # only subscription surface; no reserved-path guard is needed here.
        scheduler.start()

    @app.on_event("shutdown")
    def on_shutdown():
        scheduler.shutdown()

    @app.exception_handler(RequestValidationError)
    def validation_exception_handler(request: Request, exc: RequestValidationError):
        details = {}
        for error in exc.errors():
            details[error["loc"][-1]] = error.get("msg")
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=jsonable_encoder({"detail": details}),
        )

    # Bearer tokens live in subscription URL paths; keep them out of the
    # uvicorn access log (see app/utils/access_log_redaction.py).
    from app.utils.access_log_redaction import install_access_log_redaction

    install_access_log_redaction()

    return app, scheduler


def __getattr__(name: str):
    if name == "logger":
        value = logging.getLogger("uvicorn.error")
        globals()["logger"] = value
        return value
    if name == "scheduler":
        # Independent of the app build on purpose (see _ensure_scheduler).
        return _ensure_scheduler()
    if name == "app":
        app_obj, _ = _build_app()
        globals()["app"] = app_obj
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
