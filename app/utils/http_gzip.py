"""GZip for panel responses — with hard exclusions.

The dashboard bundle (~700 KB JS/CSS) and JSON payloads compress 3-5x,
which is the difference between instant and sluggish on a phone.
Starlette's GZipMiddleware already skips gzip/zip/image/video/font
content types; this subclass additionally skips the node-bootstrap
path (the 114 MB prebuilt agent image must never be recompressed or
buffered) and generic binary downloads.
"""
from __future__ import annotations

from starlette.middleware.gzip import (
    DEFAULT_EXCLUDED_CONTENT_TYPES, GZipMiddleware)

_SKIP_PREFIXES = ("/node-bootstrap/",)
_EXCLUDE = DEFAULT_EXCLUDED_CONTENT_TYPES + (
    "application/octet-stream", "application/x-tar",
    "application/x-bzip2", "application/x-7z-compressed",
)


class PanelGZipMiddleware(GZipMiddleware):
    def __init__(self, app, minimum_size: int = 512,
                 compresslevel: int = 6):
        # Level 6: ~same ratio as 9 on JS/JSON, a fraction of the CPU —
        # the panel host is a 2-core box also running 15 cores.
        super().__init__(app, minimum_size=minimum_size,
                         compresslevel=compresslevel,
                         exclude_content_types=_EXCLUDE)

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and \
                scope.get("path", "").startswith(_SKIP_PREFIXES):
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)
