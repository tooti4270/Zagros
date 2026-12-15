"""Bug hunt §4 M6: the subscription HTML page was rendered with
Jinja autoescape OFF, and each generated link was interpolated
into an HTML attribute AND an inline onclick JS string. A link
built from a host remark/address/path containing a quote broke out
of both contexts — corrupted page at best, script injection at
worst. Autoescape is now on for HTML templates and the copy
button carries the link in a data attribute read by addEventListener
(the pattern the QR button already used) — no inline interpolation.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401
import app.db as _db_warm  # noqa: E402,F401

from app.models.user import UserDataLimitResetStrategy, UserStatus  # noqa: E402
from app.templates import render_template  # noqa: E402

PAYLOAD = "vless://x');alert(1);//"
NAME_PAYLOAD = "<script>alert(2)</script>"


def _render() -> str:
    user = SimpleNamespace(
        username=NAME_PAYLOAD,
        status=UserStatus.active,
        data_limit=None,
        used_traffic=0,
        data_limit_reset_strategy=UserDataLimitResetStrategy.no_reset,
        expire=None,
        links=[PAYLOAD],
    )
    return render_template("subscription/index.html", {"user": user})


def test_link_cannot_break_out_of_attribute_or_js():
    html = _render()
    assert PAYLOAD not in html, "raw payload interpolated into the page"
    assert "onclick=\"copyLink('" not in html, (
        "link still interpolated into an inline JS string")
    assert "&#39;" in html or "&quot;" in html  # escaped in data-link/value


def test_username_is_html_escaped():
    html = _render()
    assert NAME_PAYLOAD not in html
    assert "&lt;script&gt;" in html
