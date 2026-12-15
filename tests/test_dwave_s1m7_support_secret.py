"""Bug hunt §1 M7: the support-bot integration secret fell back to a
hardcoded value printed in the source (and therefore in every public
mirror) — anyone could forge signed requests to the support bot as
"the panel". The published value is treated as compromised: no
fallback remains; forwarding refuses until the operator sets their
own secret in Support settings.
"""
import asyncio
from types import SimpleNamespace

import pytest

from app.platform import admin_api


class _KV:
    def __init__(self, value=None):
        self._value = value

    async def get_value(self, key):
        return self._value

    async def set_value(self, key, value):
        self._value = value


def test_no_hardcoded_secret_fallback_remains():
    assert not hasattr(admin_api, "DEFAULT_SUPPORT_INTEGRATION_SECRET")


def test_settings_return_empty_secret_when_unconfigured():
    runtime = SimpleNamespace(kv=_KV({}))
    bot_url, secret = asyncio.run(admin_api._support_settings(runtime))
    assert bot_url  # the bot URL default is not a secret and stays
    assert secret == ""


def test_settings_return_operator_secret_when_configured():
    runtime = SimpleNamespace(kv=_KV({"integration_secret": "operator-chosen-value"}))
    _url, secret = asyncio.run(admin_api._support_settings(runtime))
    assert secret == "operator-chosen-value"


def test_forwarding_refuses_without_operator_secret():
    with pytest.raises(admin_api.SupportBotError):
        asyncio.run(admin_api._forward_ticket_to_bot(
            bot_url="https://example.invalid", secret="",
            ticket_type="bug", subject="s", message="m",
            file_bytes=None, file_name=None))
