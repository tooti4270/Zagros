"""CRITICAL C2 (bug hunt §3) — MTProto config code injection.

``render_config`` interpolated ``account_id``/``secret``/``ad_tag`` into a
generated ``config.py`` with ``%``-formatting. The vendored daemon loads
that file via runpy, so a crafted ad_tag (or account_id) breaks out of the
dict literal and executes arbitrary Python in the daemon's context. The
``_TAG_RE`` validator existed in the backend, was imported by the driver,
and was never called; the store paths saved the tag verbatim.

Payload anatomy (tag): ``x"`` closes the string, ``}}`` closes the inner
dict and the USERS dict, a newline statement runs, and a trailing
``USERS2 = {`` absorbs the template's own closing brace so the module
stays syntactically valid — the same shape the daemon would execute.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.cores.drivers.mtproto.backend import LocalMtprotoBackend  # noqa: E402
from app.cores.drivers.mtproto.driver import MTProtoProxyDriver  # noqa: E402
from app.cores.exceptions import CoreError  # noqa: E402
from app.cores.types import UserAccount  # noqa: E402

TAG_PAYLOAD = 'x"\n}}\nPWNED = True\nUSERS2 = {'
ID_PAYLOAD = 'a"\n}}\nPWNED = True\nUSERS2 = {"b'
INBOUNDS = [{"tag": "mtproto", "protocol": "mtproto", "listen": "0.0.0.0",
             "port": 8585}]
SECRET = "ab" * 16


def _exec(rendered: str) -> dict:
    ns: dict = {}
    exec(compile(rendered, "config.py", "exec"), ns)
    return ns


def _backend(tmp_path) -> LocalMtprotoBackend:
    return LocalMtprotoBackend({"work_dir": str(tmp_path)})


# --------------------------------------------------------------------- #
# render level: values must stay inert string data
# --------------------------------------------------------------------- #

def test_render_tag_payload_does_not_execute(tmp_path):
    rendered = _backend(tmp_path).render_config(INBOUNDS, [
        {"account_id": "42.mallory", "secret": SECRET, "tag": TAG_PAYLOAD}])
    ns = _exec(rendered)
    assert ns.get("PWNED") is not True, "ad_tag broke out of the config"
    assert ns["USERS"]["42.mallory"]["tag"] == TAG_PAYLOAD


def test_render_account_id_payload_does_not_execute(tmp_path):
    rendered = _backend(tmp_path).render_config(INBOUNDS, [
        {"account_id": ID_PAYLOAD, "secret": SECRET, "tag": ""}])
    ns = _exec(rendered)
    assert ns.get("PWNED") is not True, "account_id broke out of the config"
    assert ns["USERS"][ID_PAYLOAD]["secret"] == SECRET


def test_render_quote_only_tag_keeps_config_valid(tmp_path):
    rendered = _backend(tmp_path).render_config(INBOUNDS, [
        {"account_id": "42.mallory", "secret": SECRET, "tag": 'a"b'}])
    ns = _exec(rendered)  # pre-fix: SyntaxError — daemon-start DoS
    assert ns["USERS"]["42.mallory"]["tag"] == 'a"b'


# --------------------------------------------------------------------- #
# driver level: the store paths must reject a non-hex tag
# --------------------------------------------------------------------- #

def _driver(tmp_path) -> MTProtoProxyDriver:
    return MTProtoProxyDriver(settings={
        "work_dir": str(tmp_path), "inbounds": INBOUNDS,
        "metrics_port": 8599})


def _account(tag: str) -> UserAccount:
    return UserAccount(user_id=42, username="mallory",
                       account_id="42.mallory", protocol="mtproto",
                       settings={"ad_tag": tag})


def test_driver_create_account_rejects_payload_tag(tmp_path):
    driver = _driver(tmp_path)
    with pytest.raises(CoreError):
        asyncio.run(driver.create_account(_account(TAG_PAYLOAD)))
    config = Path(tmp_path) / "config.py"
    if config.exists():
        assert "PWNED" not in config.read_text(encoding="utf-8")


def test_driver_sync_accounts_rejects_payload_tag(tmp_path):
    driver = _driver(tmp_path)
    with pytest.raises(CoreError):
        asyncio.run(driver.sync_accounts([_account(TAG_PAYLOAD)]))


def test_driver_accepts_valid_and_empty_tags(tmp_path):
    driver = _driver(tmp_path)
    asyncio.run(driver.create_account(_account("cd" * 16)))
    asyncio.run(driver.create_account(_account("")))
    ns = _exec((Path(tmp_path) / "config.py").read_text(encoding="utf-8"))
    assert ns["USERS"]["42.mallory"]["tag"] == ""
