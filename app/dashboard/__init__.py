import atexit
import logging
import os
import subprocess
from pathlib import Path

from app import app
from config import DEBUG, VITE_BASE_API, DASHBOARD_PATH
from fastapi import Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

logger = logging.getLogger("uvicorn.error")

base_dir = Path(__file__).parent
build_dir = base_dir / 'build'
statics_dir = build_dir / 'statics'


def build():
    proc = subprocess.Popen(
        ['npm', 'run', 'build', '--',  '--outDir', build_dir, '--assetsDir', 'statics'],
        env={**os.environ, 'VITE_BASE_API': VITE_BASE_API},
        cwd=base_dir
    )
    proc.wait()
    with open(build_dir / 'index.html', 'r') as file:
        html = file.read()
    with open(build_dir / '404.html', 'w') as file:
        file.write(html)


def run_dev():
    proc = subprocess.Popen(
        ['npm', 'run', 'dev', '--', '--host', '0.0.0.0', '--clearScreen', 'false', '--base', os.path.join(DASHBOARD_PATH, '')],
        env={**os.environ, 'VITE_BASE_API': VITE_BASE_API},
        cwd=base_dir
    )

    atexit.register(proc.terminate)


def resolve_static_file(root: Path, full_path: str) -> Path | None:
    """The real file under *root* for *full_path*, or None.

    Traversal-proof: the resolved candidate must stay inside the
    resolved root (``../`` segments, absolute paths and symlinks
    pointing out all fail closed)."""
    if not full_path:
        return None
    root_resolved = root.resolve()
    candidate = (root_resolved / full_path).resolve()
    if not candidate.is_relative_to(root_resolved):
        return None
    return candidate if candidate.is_file() else None


def deep_link_target(dash_path: str, full_path: str,
                     query: str = "") -> str | None:
    """Hash-route URL for an SPA deep link, or None for a real 404.

    Item 6: ``/dashboard/users`` used to 404 (the SPA is hash-routed,
    so only ``/dashboard/#/users`` worked — a bookmark or a pasted
    link died). A path that is not a real file and does not look like
    an asset (no extension in the last segment, not under ``statics/``)
    is a page route: redirect it to its hash form, query preserved.
    Asset-looking misses stay an honest 404 so a broken deploy is
    visible instead of serving HTML where JS was expected."""
    clean = full_path.strip("/")
    if not clean:
        return None
    if clean == "statics" or clean.startswith("statics/"):
        return None
    if "." in clean.rsplit("/", 1)[-1]:
        return None
    target = f"{dash_path}/#/{clean}"
    if query:
        target = f"{target}?{query}"
    return target


def run_build():
    if not build_dir.is_dir():
        try:
            build()
        except (OSError, subprocess.SubprocessError) as exc:
            # Deployment robustness: a missing frontend bundle must never
            # prevent the panel API from booting (the Docker image ships the
            # bundle; source checkouts may not have node available).
            logger.warning(
                "dashboard bundle unavailable and could not be built (%s); "
                "the panel API stays up and %s returns 503 until assets exist.",
                exc, DASHBOARD_PATH)

    dash_path = DASHBOARD_PATH.rstrip('/') or "/dashboard"

    if build_dir.is_dir():
        # These routes are installed during FastAPI startup, after the
        # configurable subscription route ``/{sub_path:path}/{token}`` was
        # registered. Starlette dispatches in route order, so merely
        # appending them lets that greedy public route swallow paths
        # such as /dashboard/statics/index.js. Move only these
        # exact-prefix routes to the front; finite API routes remain
        # ordered as registered.
        mount_start = len(app.router.routes)

        @app.get(dash_path, include_in_schema=False)
        def dashboard_root():
            return RedirectResponse(dash_path + "/", status_code=307)

        @app.get(dash_path + "/", include_in_schema=False)
        @app.get(dash_path + "/{full_path:path}", include_in_schema=False)
        def dashboard_spa(request: Request, full_path: str = ""):
            if not full_path:
                # index.html names the hashed bundles: never cache it,
                # so a deploy is picked up on the next page load.
                return FileResponse(
                    build_dir / "index.html",
                    headers={"Cache-Control": "no-cache"})
            static_file = resolve_static_file(build_dir, full_path)
            if static_file is not None:
                # Vite emits content-hashed names under statics/: the
                # URL changes whenever the bytes do, so browsers may
                # keep them forever (repeat visits skip ~700 KB).
                headers = (
                    {"Cache-Control": "public, max-age=31536000, immutable"}
                    if full_path.startswith("statics/")
                    else {"Cache-Control": "no-cache"})
                return FileResponse(static_file, headers=headers)
            target = deep_link_target(
                dash_path, full_path, request.url.query)
            if target is not None:
                return RedirectResponse(target, status_code=302)
            return JSONResponse(status_code=404,
                                content={"detail": "Not Found"})

        app.mount(
            '/statics/',
            StaticFiles(directory=statics_dir, html=True),
            name="statics"
        )
        dashboard_mounts = app.router.routes[mount_start:]
        del app.router.routes[mount_start:]
        app.router.routes[0:0] = dashboard_mounts
        return

    @app.get(dash_path, include_in_schema=False)
    @app.get(dash_path + "/{full_path:path}", include_in_schema=False)
    def dashboard_unavailable(full_path: str = ""):
        return JSONResponse(
            status_code=503,
            content={"detail": "dashboard frontend bundle is not installed on "
                               "this deployment; the API and ops endpoints are "
                               "fully functional (image builds include the bundle)."},
        )


@app.on_event("startup")
def startup():
    if DEBUG:
        run_dev()
    else:
        run_build()
