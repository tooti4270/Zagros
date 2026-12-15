from app.telegram import bot

from telebot import types
from telebot.custom_filters import AdvancedCustomFilter

from config import TELEGRAM_ADMIN_ID


def is_bot_admin(telegram_id) -> bool:
    """§4 M1: who counts as a bot admin.

    Two sources, either sufficient: the static TELEGRAM_ADMIN_ID env
    list, or a panel admin whose Admin.telegram_id matches (resolved
    live from the database — the env-only list meant a removed admin
    kept bot access until a restart, and a reseller admin granted a
    panel account never got any)."""
    if telegram_id is None:
        return False
    try:
        telegram_id = int(telegram_id)
    except (TypeError, ValueError):
        return False
    if telegram_id in TELEGRAM_ADMIN_ID:
        return True
    try:
        from app.db import GetDB, crud

        with GetDB() as db:
            return crud.get_admin_by_telegram_id(db, telegram_id) is not None
    except Exception:  # noqa: BLE001 — a DB hiccup must not crash the bot
        return False


class IsAdminFilter(AdvancedCustomFilter):
    key = 'is_admin'

    def check(self, message, text):
        """
        :meta private:
        """
        # §4 M1: always the SENDER's id. The old message branch checked
        # message.chat.id, so every member of a group whose chat id
        # appeared in the admin list passed as an admin.
        return is_bot_admin(
            getattr(getattr(message, "from_user", None), "id", None))


def register_next_step_admin_only(message, func, *args, **kwargs):
    """§4 M1: telebot next-step handlers bypass custom filters — a
    continuation registered by an admin-gated handler would fire for
    ANY next message in that chat (e.g. another member of a group).
    Every registration in handlers/admin.py goes through here so the
    continuation re-checks the sender before running."""
    def guarded(msg, *a, **k):
        if not is_bot_admin(getattr(getattr(msg, "from_user", None),
                                     "id", None)):
            return bot.reply_to(msg, "⛔ Admins only.")
        return func(msg, *a, **k)

    return bot.register_next_step_handler(message, guarded, *args, **kwargs)


def cb_query_equals(text: str):
    return lambda query: query.data == text


def cb_query_startswith(text: str):
    return lambda query: query.data.startswith(text)


def setup() -> None:
    bot.add_custom_filter(IsAdminFilter())
