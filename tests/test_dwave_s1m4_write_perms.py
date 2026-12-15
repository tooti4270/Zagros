"""Bug hunt §1 M4 (write half): the legacy user router's mutating
endpoints POST /user/{username}/reset, /revoke_sub and /active-next
depended on Admin.get_current only — an admin whose permission
document sets users=view (or hidden) could still reset traffic,
revoke subscriptions and activate next plans. They must require
fastapi_dep("users", "edit") like add/modify/delete. (The read half
was closed in Block C, commit a8e5e53.)
"""
import pytest
from fastapi import HTTPException

import app as _app_warm

_app_warm.app  # noqa: B018 - warm the legacy import chain first (cycle)

from app.routers import user as user_router  # noqa: E402

TARGETS = {
    "/api/user/{username}/reset",
    "/api/user/{username}/revoke_sub",
    "/api/user/{username}/active-next",
}


def _admin_dependency(route):
    """The callable behind the route's `admin` parameter, if any."""
    for param in route.dependant.dependencies:
        if param.name == "admin":
            return param.call
    return None


def _closure_values(fn):
    cells = getattr(fn, "__closure__", None) or []
    return [c.cell_contents for c in cells]


def test_mutating_endpoints_require_users_edit():
    found = {}
    for route in user_router.router.routes:
        if getattr(route, "path", None) in TARGETS and "POST" in (route.methods or set()):
            found[route.path] = route
    assert set(found) == TARGETS, f"missing routes: {TARGETS - set(found)}"
    for path, route in found.items():
        dep = _admin_dependency(route)
        assert dep is not None, f"{path} has no admin dependency at all"
        values = _closure_values(dep)
        assert "users" in values and "edit" in values, (
            f"{path} admin dependency is not fastapi_dep('users','edit'): "
            f"{dep!r} closure={values!r}")


class _FakeAdmin:
    def __init__(self, permissions):
        self.is_sudo = False
        self.permissions = permissions


def test_dependency_actually_denies_view_only_admin():
    route = next(r for r in user_router.router.routes
                 if getattr(r, "path", None) == "/api/user/{username}/reset")
    dep = _admin_dependency(route)
    view_only = _FakeAdmin({"v": 1, "sections": {"users": "view"}, "inbounds": None})
    with pytest.raises(HTTPException) as err:
        dep(admin=view_only)
    assert err.value.status_code == 403
    editor = _FakeAdmin({"v": 1, "sections": {"users": "edit"}, "inbounds": None})
    assert dep(admin=editor) is editor


def test_template_gets_require_templates_view():
    from app.routers import user_template as template_router

    checked = 0
    for route in template_router.router.routes:
        if "GET" not in (getattr(route, "methods", None) or set()):
            continue
        if getattr(route, "path", "") not in (
                "/api/user_template", "/api/user_template/{template_id}"):
            continue
        dep = _admin_dependency(route)
        assert dep is not None, f"{route.path} has no admin dependency"
        values = _closure_values(dep)
        assert "templates" in values and "view" in values, (
            f"{route.path} GET is not fastapi_dep('templates','view'): "
            f"closure={values!r}")
        checked += 1
    assert checked == 2
