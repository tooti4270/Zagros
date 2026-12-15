"""Bug hunt §4 M2: Discord webhook validation was a string prefix
check — https://discord.com@127.0.0.1:8000/hook passes startswith
while urlparse puts discord.com in the USERINFO and 127.0.0.1 in the
host, turning the panel into an SSRF client on every report event.
Validation must parse the URL: https scheme, host discord.com /
discordapp.com (or a subdomain), and no userinfo.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as _app_warm  # noqa: E402,F401 — package first (circular-import order)
import app.db as _db_warm  # noqa: E402,F401 — db first: models.admin <-> db.crud cycle resolves this way

from app.models.admin import AdminCreate, AdminModify  # noqa: E402

SSRF_URLS = [
    "https://discord.com@127.0.0.1:8000/hook",
    "https://discord.com@169.254.169.254/latest/meta-data/",
    "https://discord.com@attacker.example/hook",
    "https://discord.com.evil.example/api/webhooks/1/x",
    "https://notdiscord.com/api/webhooks/1/x",
    "http://discord.com/api/webhooks/1/x",
    "https://user:pass@discord.com/api/webhooks/1/x",
]

LEGIT_URLS = [
    "https://discord.com/api/webhooks/123/abc",
    "https://discordapp.com/api/webhooks/123/abc",
    "https://canary.discord.com/api/webhooks/123/abc",
]


@pytest.mark.parametrize("url", SSRF_URLS)
def test_create_rejects_ssrf_webhooks(url):
    with pytest.raises(ValidationError):
        AdminCreate(username="someadmin", password="pw123456",
                    is_sudo=False, discord_webhook=url)


@pytest.mark.parametrize("url", SSRF_URLS)
def test_modify_rejects_ssrf_webhooks(url):
    with pytest.raises(ValidationError):
        AdminModify(is_sudo=False, discord_webhook=url)


@pytest.mark.parametrize("url", LEGIT_URLS)
def test_legit_webhooks_still_accepted(url):
    admin = AdminCreate(username="someadmin", password="pw123456",
                        is_sudo=False, discord_webhook=url)
    assert admin.discord_webhook == url
