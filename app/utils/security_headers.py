"""Security response headers for every panel HTTP response.

One place, applied by the outermost user middleware in ``app/__init__``
so dashboard HTML, API JSON, subscription pages, redirects and error
responses all carry the same baseline (previously only an opt-in HSTS
header existed, and only when ZAGROS_HSTS was set).

Deliberately conservative so nothing legitimate breaks:

* No script/style CSP directives — the dashboard shell uses an inline
  pre-paint script and subscription pages are operator-authored
  templates with inline JS/CSS. Only ``frame-ancestors 'self'`` is
  pinned (clickjacking), matching X-Frame-Options: SAMEORIGIN so the
  dashboard's own sandboxed template-preview iframe keeps working.
* Endpoint-set headers win for framing/CSP/cache (``setdefault``):
  an endpoint that intentionally frames or caches opts out explicitly.
  nosniff / no-referrer are forced — subscription bearer tokens live
  in URL paths, so a Referer must never leak them to third parties.
* HSTS is sent on every HTTPS response. ``includeSubDomains`` stays
  opt-in (ZAGROS_HSTS=true) because it also pins every sibling
  subdomain of the panel host to HTTPS for a year.
* ``/api/`` responses default to ``Cache-Control: no-store`` (tokens,
  configs and account data must not sit in browser/proxy caches);
  endpoints that set their own Cache-Control keep it.
"""
from __future__ import annotations

HSTS_MAX_AGE = 31536000

_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=()"


def security_headers(scheme: str, path: str, *,
                     hsts_include_subdomains: bool = False) -> dict:
    """Header name -> (value, force). ``force`` overwrites any existing
    value; otherwise the header is only set when absent."""
    headers = {
        "X-Content-Type-Options": ("nosniff", True),
        "Referrer-Policy": ("no-referrer", True),
        "X-Frame-Options": ("SAMEORIGIN", False),
        "Content-Security-Policy": ("frame-ancestors 'self'", False),
        "Permissions-Policy": (_PERMISSIONS_POLICY, False),
        "Cross-Origin-Opener-Policy": ("same-origin", False),
    }
    if (scheme or "").lower() == "https":
        value = f"max-age={HSTS_MAX_AGE}"
        if hsts_include_subdomains:
            value += "; includeSubDomains"
        headers["Strict-Transport-Security"] = (value, True)
    if (path or "").startswith("/api/"):
        headers["Cache-Control"] = ("no-store", False)
    return headers


def apply_security_headers(response_headers, scheme: str, path: str, *,
                           hsts_include_subdomains: bool = False) -> None:
    """Apply the baseline to a Starlette ``MutableHeaders`` (or dict)."""
    # Never advertise the server stack (uvicorn also runs with
    # server_header=False; this covers any other listener).
    try:
        del response_headers["server"]
    except KeyError:
        pass
    for name, (value, force) in security_headers(
            scheme, path,
            hsts_include_subdomains=hsts_include_subdomains).items():
        if force or name not in response_headers:
            response_headers[name] = value


def sanitize_cors_origins(origins) -> tuple:
    """Drop the ``*`` wildcard: with allow_credentials=True Starlette
    would reflect ANY origin back with credentials allowed, turning
    the CORS allow-list into an open door. Returns (clean, dropped)."""
    clean, dropped = [], False
    for origin in origins or []:
        origin = str(origin).strip()
        if not origin:
            continue
        if origin == "*":
            dropped = True
            continue
        if origin not in clean:
            clean.append(origin)
    return clean, dropped
