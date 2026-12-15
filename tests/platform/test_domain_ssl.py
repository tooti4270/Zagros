"""One-click domain + SSL: DNS verification, staging ACME, enable/revert
orchestration against a mock ACME issuer + mock host agent.

No real domain / CA exists in tests: the issuer boundary is scripted
(it writes a REAL self-signed pair into the managed store exactly like
acme.issue does), DNS resolution is injected, and the host agent is a
recorder. Everything the panel itself decides — DNS verdicts, port
conflict refusal, portal/subscription update, pending-transaction
rollback, revert-to-HTTP, Persian errors — runs for real.
"""
from __future__ import annotations

import asyncio
import subprocess

import pytest
from fastapi import HTTPException

from app.platform import acme, admin_api, certificates, domain_ssl
from app.platform.network_settings import HostNetworkRequest


# --------------------------------------------------------------------- #
# DNS check logic
# --------------------------------------------------------------------- #

def _resolver(mapping):
    def resolve(domain):
        return mapping.get(domain, ([], []))
    return resolve


def test_dns_ok_when_a_record_points_at_server():
    out = domain_ssl.check_dns(
        "panel.example.com", server_ips=["203.0.113.10"],
        resolver=_resolver({"panel.example.com": (["203.0.113.10"], [])}))
    assert out["ok"] is True and out["code"] == "dns_ok"
    assert "درست" in out["message_fa"]


def test_dns_mismatch_and_missing_are_persian_and_actionable():
    out = domain_ssl.check_dns(
        "panel.example.com", server_ips=["203.0.113.10"],
        resolver=_resolver({"panel.example.com": (["198.51.100.7"], [])}))
    assert out["ok"] is False and out["code"] == "dns_mismatch"
    assert "203.0.113.10" in out["message_fa"]  # tells operator the A value
    assert "A" in out["guidance_fa"]

    out = domain_ssl.check_dns(
        "panel.example.com", server_ips=["203.0.113.10"],
        resolver=_resolver({}))
    assert out["ok"] is False and out["code"] == "dns_no_records"


def test_dns_aaaa_pointing_elsewhere_blocks_http01():
    # Let's Encrypt may validate over IPv6; a stray AAAA breaks issuance
    # even when the A record is right — must be called out, not hidden.
    out = domain_ssl.check_dns(
        "panel.example.com", server_ips=["203.0.113.10"],
        resolver=_resolver({"panel.example.com": (["203.0.113.10"],
                                                  ["2001:db8::1"])}))
    assert out["ok"] is False and out["code"] == "dns_aaaa_mismatch"
    assert "AAAA" in out["message_fa"]


def test_dns_unknown_server_ip_is_honest_not_a_pass():
    out = domain_ssl.check_dns(
        "panel.example.com", server_ips=[],
        resolver=_resolver({"panel.example.com": (["203.0.113.10"], [])}))
    assert out["ok"] is False and out["code"] == "server_ip_unknown"


def test_domain_validation_rejects_wildcard_ip_and_url():
    for bad in ("*.example.com", "203.0.113.10", "https://x.example.com",
                "localhost", ""):
        with pytest.raises(domain_ssl.DomainSSLError):
            domain_ssl.validate_panel_domain(bad)
    assert domain_ssl.validate_panel_domain("Panel.Example.COM.") == \
        "panel.example.com"


def test_acme_error_mapping_is_plain_persian():
    msg = domain_ssl.persian_acme_error(
        "certbot failed: urn:ietf:params:acme:error:unauthorized "
        "Invalid response from http://panel.example.com/.well-known/...")
    assert "پورت ۸۰" in msg or "پورت 80" in msg
    msg = domain_ssl.persian_acme_error("too many certificates already issued")
    assert "محدودیت" in msg


# --------------------------------------------------------------------- #
# staging ACME plumbing (mock provider boundary)
# --------------------------------------------------------------------- #

def test_staging_flag_reaches_provider_command_lines():
    certbot = acme.ProviderInfo("certbot", "certbot", "/usr/bin/certbot")
    cmds = acme._issue_commands(certbot, "panel.example.com", None,
                                staging=True)
    assert "--staging" in cmds[0]
    cmds = acme._issue_commands(certbot, "panel.example.com", None)
    assert "--staging" not in cmds[0]

    acmesh = acme.ProviderInfo("acme.sh", "acme.sh", "/x/acme.sh")
    cmds = acme._issue_commands(acmesh, "panel.example.com", None,
                                staging=True)
    assert any("--staging" in c for c in cmds)

    lego = acme.ProviderInfo("lego", "lego", "/x/lego")
    cmds = acme._issue_commands(lego, "panel.example.com", "a@b.co",
                                staging=True)
    assert any("acme-staging-v02" in " ".join(c) for c in cmds)


def test_staging_issue_marks_sidecar(monkeypatch, tmp_path):
    data = str(tmp_path / "data")
    home = tmp_path / "home"
    from app.utils.crypto import generate_certificate
    pair = generate_certificate()

    def run(argv, timeout, **kw):
        if "--install-cert" in argv:
            staging = home / ".acme.sh" / ".zagros-export" / \
                argv[argv.index("-d") + 1]
            staging.mkdir(parents=True, exist_ok=True)
            (staging / "fullchain.pem").write_text(pair["cert"])
            (staging / "key.pem").write_text(pair["key"])
        return subprocess.CompletedProcess(argv, 0, "ok", "")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(acme, "port80_probe", lambda: None)
    monkeypatch.setattr(
        acme, "pick_provider",
        lambda _pid=None: acme.ProviderInfo("acme.sh", "acme.sh", "/x/acme.sh"))
    out = acme.issue(data, "panel.example.com", run=run, staging=True)
    assert out["ok"] and out["staging"] is True
    meta = acme._read_sidecar(data, "panel.example.com")
    assert meta["staging"] is True
    assert acme.list_acme(data)[0]["staging"] is True


# --------------------------------------------------------------------- #
# enable / revert orchestration (mock issuer + mock host agent)
# --------------------------------------------------------------------- #

class _KV:
    def __init__(self, values=None):
        self.values = dict(values or {})

    async def get_value(self, key):
        return self.values.get(key)

    async def set_value(self, key, value):
        self.values[key] = value


class _PortalStore:
    def __init__(self):
        from app.portal.models import PortalSettings
        self.settings = PortalSettings(
            public_domain=None, public_scheme="http", public_port=8000,
            listener_mode="shared")

    async def get_portal_settings(self):
        return self.settings

    async def save_portal_settings(self, settings):
        self.settings = settings
        return settings


class _Listener:
    def __init__(self):
        self.applied = []

    async def apply(self, settings, runtime, app=None):
        self.applied.append(settings)
        return {"running": False, "mode": settings.listener_mode}


class _Manager:
    def list_cores(self):
        return []


class _Runtime:
    def __init__(self, tmp_path):
        self.database_url = f"sqlite:///{tmp_path}/zagros.db"
        initial = {
            "domain": None, "port": 8000, "scheme": "http",
            "bind_address": "0.0.0.0", "trusted_proxies": [],
            "hsts": False, "redirect_http_to_https": False,
            "tls_certificate_id": None,
        }
        self.kv = _KV({
            admin_api._PANEL_NETWORK_KEY: initial,
            admin_api._PANEL_NETWORK_APPLIED_KEY: initial,
        })
        self.core_manager = _Manager()
        self.portal_settings = _PortalStore()
        self.subscription_listener = _Listener()
        self.session_factory = None
        self.cipher = None


def _mock_issuer(monkeypatch, tmp_path, *, staging_cert=False):
    """Scripted acme.issue: deploys a REAL pair (SAN = domain) + sidecar."""
    calls = []

    def fake_issue(data_dir, domain, *, email=None, provider_id=None,
                   force=False, staging=False, **kw):
        calls.append({"domain": domain, "staging": staging, "force": force})
        pair = certificates.self_signed(
            data_dir, domain, domain, san_dns=[domain], overwrite=True)
        acme._write_sidecar(data_dir, domain, provider="certbot",
                            email=email, staging=bool(staging),
                            issued_at="2026-12-12T00:00:00+00:00")
        return {"ok": True, "domain": domain, "provider": "certbot",
                "staging": bool(staging), "message": "issued"}

    monkeypatch.setattr(acme, "issue", fake_issue)
    return calls


def _mock_host(monkeypatch):
    requests = []

    def fake_request(self, settings, operation_id=None):
        requests.append(settings)
        return {"accepted": True, "status": "pending",
                "operation_id": operation_id,
                "public_url": settings.public_url()}

    monkeypatch.setattr(HostNetworkRequest, "agent_ready", lambda self: True)
    monkeypatch.setattr(HostNetworkRequest, "request", fake_request)
    return requests


def _mock_dns_ok(monkeypatch):
    monkeypatch.setattr(
        domain_ssl, "check_dns",
        lambda domain, **kw: {"ok": True, "code": "dns_ok", "domain": domain,
                              "resolved_a": ["203.0.113.10"],
                              "resolved_aaaa": [],
                              "server_ips": ["203.0.113.10"],
                              "message_fa": "DNS درست است",
                              "guidance_fa": ""})
    monkeypatch.setattr(domain_ssl, "port80_status",
                        lambda: {"free": True, "message_fa": "پورت 80 آزاد است"})


async def _no_conflict(*_a, **_kw):
    return []


def test_enable_happy_path_issues_applies_and_updates_subscription(
        monkeypatch, tmp_path):
    runtime = _Runtime(tmp_path)
    calls = _mock_issuer(monkeypatch, tmp_path)
    host = _mock_host(monkeypatch)
    _mock_dns_ok(monkeypatch)
    monkeypatch.setattr(admin_api, "_validate_panel_port_ownership",
                        _no_conflict)

    body = admin_api.DomainSSLBody(domain="panel.example.com",
                                   email="ops@example.com", https_port=443)
    out = asyncio.run(admin_api.domain_ssl_enable(body, runtime))
    assert out["ok"] is True and out["staging"] is False
    assert out["public_url"] == "https://panel.example.com"
    assert calls and calls[0]["staging"] is False
    # host agent asked to bind https/443 with the managed cert
    assert host[0].scheme == "https" and host[0].port == 443
    assert host[0].tls_certificate_id == "certs/panel.example.com/fullchain.pem"
    # subscription follows the panel (shared listener)
    portal = runtime.portal_settings.settings
    assert portal.public_domain == "panel.example.com"
    assert portal.public_scheme == "https" and portal.public_port == 443
    assert portal.tls_certificate_id == "certs/panel.example.com/fullchain.pem"
    # pending transaction carries rollback material incl. previous portal
    pending = runtime.kv.values[admin_api._PANEL_NETWORK_PENDING_KEY]
    assert pending["previous"]["scheme"] == "http"
    assert pending["portal_previous"]["public_scheme"] == "http"
    # state finalizes only when the host agent reports success
    state = pending["domain_ssl_state"]
    assert state["domain"] == "panel.example.com"
    assert state["previous_network"]["port"] == 8000


def test_enable_refuses_when_dns_wrong_and_issues_nothing(
        monkeypatch, tmp_path):
    runtime = _Runtime(tmp_path)
    calls = _mock_issuer(monkeypatch, tmp_path)
    host = _mock_host(monkeypatch)
    monkeypatch.setattr(
        domain_ssl, "check_dns",
        lambda domain, **kw: {"ok": False, "code": "dns_mismatch",
                              "domain": domain, "resolved_a": ["198.51.100.7"],
                              "resolved_aaaa": [],
                              "server_ips": ["203.0.113.10"],
                              "message_fa": "دامنه به این سرور اشاره نمی‌کند",
                              "guidance_fa": "رکورد A را روی 203.0.113.10 بگذارید"})
    body = admin_api.DomainSSLBody(domain="panel.example.com")
    with pytest.raises(HTTPException) as caught:
        asyncio.run(admin_api.domain_ssl_enable(body, runtime))
    assert caught.value.status_code == 422
    assert "اشاره نمی‌کند" in caught.value.detail["message_fa"]
    assert calls == [] and host == []  # nothing issued, nothing applied
    assert runtime.kv.values[admin_api._PANEL_NETWORK_KEY]["scheme"] == "http"


def test_enable_refuses_443_conflict_before_issuance(monkeypatch, tmp_path):
    runtime = _Runtime(tmp_path)
    calls = _mock_issuer(monkeypatch, tmp_path)
    host = _mock_host(monkeypatch)
    _mock_dns_ok(monkeypatch)

    async def conflict(*_a, **_kw):
        raise HTTPException(409, "Port 443 is already owned by OpenConnect")

    monkeypatch.setattr(admin_api, "_validate_panel_port_ownership", conflict)
    body = admin_api.DomainSSLBody(domain="panel.example.com", https_port=443)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(admin_api.domain_ssl_enable(body, runtime))
    assert caught.value.status_code == 409
    assert "۴۴۳" in str(caught.value.detail) or "443" in str(caught.value.detail)
    assert "8443" in str(caught.value.detail)  # actionable alternative
    assert calls == [] and host == []


def test_staging_enable_issues_but_never_applies_https(monkeypatch, tmp_path):
    runtime = _Runtime(tmp_path)
    calls = _mock_issuer(monkeypatch, tmp_path)
    host = _mock_host(monkeypatch)
    _mock_dns_ok(monkeypatch)
    monkeypatch.setattr(admin_api, "_validate_panel_port_ownership",
                        _no_conflict)
    body = admin_api.DomainSSLBody(domain="panel.example.com", staging=True)
    out = asyncio.run(admin_api.domain_ssl_enable(body, runtime))
    assert out["ok"] is True and out["staging"] is True
    assert out["applied"] is False
    assert calls[0]["staging"] is True
    assert host == []  # panel stays on HTTP — staging cert is untrusted
    assert runtime.kv.values[admin_api._PANEL_NETWORK_KEY]["scheme"] == "http"


def test_revert_restores_previous_http_and_subscription(
        monkeypatch, tmp_path):
    runtime = _Runtime(tmp_path)
    _mock_issuer(monkeypatch, tmp_path)
    host = _mock_host(monkeypatch)
    _mock_dns_ok(monkeypatch)
    monkeypatch.setattr(admin_api, "_validate_panel_port_ownership",
                        _no_conflict)
    asyncio.run(admin_api.domain_ssl_enable(
        admin_api.DomainSSLBody(domain="panel.example.com"), runtime))
    # host agent succeeded -> finalize
    pending = runtime.kv.values[admin_api._PANEL_NETWORK_PENDING_KEY]
    monkeypatch.setattr(
        HostNetworkRequest, "status",
        lambda self, operation_id=None: {
            "operation_id": operation_id, "status": "success"})
    asyncio.run(admin_api._reconcile_panel_network_transaction(runtime))
    assert runtime.kv.values[admin_api._PANEL_NETWORK_PENDING_KEY] is None

    out = asyncio.run(admin_api.domain_ssl_revert(
        admin_api.DomainSSLRevertBody(), runtime))
    assert out["ok"] is True
    assert host[-1].scheme == "http" and host[-1].port == 8000
    portal = runtime.portal_settings.settings
    assert portal.public_scheme == "http" and portal.public_port == 8000
    assert portal.force_https is False


def test_host_failure_rolls_back_portal_too(monkeypatch, tmp_path):
    runtime = _Runtime(tmp_path)
    _mock_issuer(monkeypatch, tmp_path)
    _mock_host(monkeypatch)
    _mock_dns_ok(monkeypatch)
    monkeypatch.setattr(admin_api, "_validate_panel_port_ownership",
                        _no_conflict)
    asyncio.run(admin_api.domain_ssl_enable(
        admin_api.DomainSSLBody(domain="panel.example.com"), runtime))
    assert runtime.portal_settings.settings.public_scheme == "https"
    monkeypatch.setattr(
        HostNetworkRequest, "status",
        lambda self, operation_id=None: {
            "operation_id": operation_id, "status": "failed",
            "rolled_back": True})
    asyncio.run(admin_api._reconcile_panel_network_transaction(runtime))
    assert runtime.kv.values[admin_api._PANEL_NETWORK_KEY]["scheme"] == "http"
    assert runtime.portal_settings.settings.public_scheme == "http"
    assert runtime.portal_settings.settings.public_port == 8000


def test_auto_renew_reloads_panel_only_for_panel_cert(monkeypatch):
    from app.platform import settings_kv

    store = {
        domain_ssl.PANEL_NETWORK_APPLIED_KEY: {
            "domain": "panel.example.com", "port": 443, "scheme": "https",
            "bind_address": "0.0.0.0", "trusted_proxies": [],
            "hsts": False, "redirect_http_to_https": False,
            "tls_certificate_id": "certs/panel.example.com/fullchain.pem",
        },
    }
    monkeypatch.setattr(settings_kv, "load",
                        lambda sf, key, default=None: store.get(key, default))
    requests = []

    class _Agent:
        def agent_ready(self):
            return True

        def request(self, settings, operation_id=None):
            requests.append(settings)
            return {"accepted": True, "operation_id": "x" * 32}

    # unrelated cert renewed -> no panel restart
    assert domain_ssl.maybe_reload_panel_after_renew(
        object(), ["other.example.com"], requester=_Agent()) is None
    assert requests == []
    # panel cert renewed -> identical binding re-applied via host agent
    out = domain_ssl.maybe_reload_panel_after_renew(
        object(), ["panel.example.com"], requester=_Agent())
    assert out["accepted"] is True
    assert requests[0].scheme == "https" and requests[0].port == 443
    # pending transaction -> never clobber it
    store[domain_ssl.PANEL_NETWORK_PENDING_KEY] = {"operation_id": "y" * 32}
    assert domain_ssl.maybe_reload_panel_after_renew(
        object(), ["panel.example.com"], requester=_Agent()) is None
    assert len(requests) == 1
