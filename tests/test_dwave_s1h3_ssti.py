"""Bug hunt §1 H3: operator subscription templates rendered in a plain
jinja2.Environment — no sandbox. A templates-edit admin could traverse
dunders (lipsum.__globals__, ''.__class__.__subclasses__ …) and execute
code in the panel process at upload-time test render. The environment
must be a SandboxedEnvironment while legitimate templates keep working.
"""
import pytest
from jinja2.exceptions import SecurityError, UndefinedError

from app.portal.templates_store import build_environment


def _render(source, **ctx):
    env = build_environment()
    return env.from_string(source).render(**ctx)


def test_dunder_traversal_is_blocked():
    # A bare dunder print degrades to an empty (unsafe) Undefined under
    # the sandbox + ChainableUndefined — nothing leaks into the output;
    # the full escape CHAIN (the actual exploit) raises.
    assert _render("{{ ''.__class__.__mro__ }}") == ""
    with pytest.raises((SecurityError, UndefinedError)):
        _render("{{ ''.__class__.__mro__[1].__subclasses__() }}")
    out = _render("{{ x.__class__ }}", x="abc")
    assert out == ""


def test_lipsum_globals_escape_is_blocked():
    with pytest.raises(SecurityError):
        _render("{{ lipsum.__globals__['os'].popen('echo pwned').read() }}")


def test_config_object_escape_is_blocked():
    with pytest.raises(SecurityError):
        _render("{{ config.__class__.__init__.__globals__['os'].popen('echo pwned').read() }}")


def test_legitimate_template_still_renders():
    out = _render(
        "Hello {{ user.username }}, used {{ user.used_traffic | bytesformat }}",
        user={"username": "alice", "used_traffic": 2048},
    )
    assert "alice" in out
    assert "2.0" in out  # bytesformat renders KiB-ish output


def test_now_global_still_available():
    out = _render("{{ now().year }}")
    assert out.strip().isdigit()
