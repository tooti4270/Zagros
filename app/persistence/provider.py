"""SQL-backed data providers for the Client API and Subscription Portal.

Bridges the hexagonal ports onto SQLAlchemy repositories + the live
CoreManager. Only accounts of **enabled, loaded** cores are delivered —
a stopped/uninstalled core's material is honestly skipped (the portal
shows the rest; the app simply doesn't list that core).
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from app.applicationapi.models import canonical_access_mode
from app.cores.manager import CoreManager
from app.cores.types import UserAccount
from app.persistence.repositories import SQLQuotaStore, UserRepository
from app.portal.models import PortalUserView
from app.portal.service import SubscriptionContext
from app.utils.online import ONLINE_WINDOW_SECONDS

_ONLINE_GRACE_SECONDS = ONLINE_WINDOW_SECONDS


def _user_record_view(row, used: int) -> dict[str, Any]:
    online = False
    if row.online_at is not None:
        age = (datetime.now(timezone.utc) - row.online_at).total_seconds()
        online = age < _ONLINE_GRACE_SECONDS
    return {
        "id": row.id,
        "username": row.username,
        "status": row.status,
        "expire_at": row.expire_at,
        "online": online,
        "app_username": row.app_username,
        "app_password_hash": row.app_password_hash,
        "access_mode": (
            canonical_access_mode(row.access_mode or row.client_auth_mode).value
            if (row.access_mode or row.client_auth_mode) else None
        ),
        "client_auth_mode": row.client_auth_mode,
        "used_bytes": used,
        "data_limit_bytes": row.data_limit_bytes,
        "download_limit_mbps": int(row.download_limit_mbps or 0),
        "upload_limit_mbps": int(row.upload_limit_mbps or 0),
        # Marzban-parity extras for operator-authored subscription templates
        "note": getattr(row, "note", None),
        "data_limit_reset_strategy": str(
            getattr(row, "data_limit_reset_strategy", None) or "no_reset"),
        "created_at": getattr(row, "created_at", None),
        "online_at": row.online_at,
    }


def _legacy_subscription_extras(username: str) -> dict[str, Any]:
    """Columns only the legacy users row keeps (last subscription fetch,
    traffic reset history) — Marzban-parity decoration for operator page
    templates. ONE column query, no ORM row, no relationship loads: this
    runs on every subscription fetch. Best-effort: a missing legacy stack
    or table yields ``{}`` and the page renders without them."""
    try:
        from sqlalchemy import func, select

        from app.db.base import SessionLocal
        from app.db.models import User, UserUsageResetLogs
    except Exception:  # noqa: BLE001 — bare platform boot without legacy tables
        return {}
    try:
        with SessionLocal() as db:
            reset_total = (
                select(func.coalesce(func.sum(UserUsageResetLogs.used_traffic_at_reset), 0))
                .where(UserUsageResetLogs.user_id == User.id)
                .scalar_subquery()
            )
            row = db.execute(
                select(User.sub_updated_at, User.sub_last_user_agent, reset_total)
                .where(User.username == username)
            ).first()
    except Exception:  # noqa: BLE001 — extras are decoration, never a failure
        return {}
    if row is None:
        return {}
    return {
        "sub_updated_at": row[0],
        "sub_last_user_agent": row[1],
        "reset_used_bytes": int(row[2] or 0),
    }


def _aware(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


class SQLOnlineDataAdapter:
    """Implements ClientDataProvider + PortalDataProvider against SQL + live cores."""

    def __init__(self, session_factory, users: UserRepository,
                 quota: SQLQuotaStore, core_manager: CoreManager) -> None:
        self._sf = session_factory
        self._users = users
        self._quota = quota
        self._manager = core_manager

    # ---------------- shared identity views ---------------- #
    async def get_user_record(self, user_id: int) -> dict[str, Any] | None:
        def _sync() -> dict[str, Any] | None:
            row = self._users.get_user(user_id)
            return None if row is None else row
        row = await asyncio.to_thread(_sync)
        if row is None:
            return None
        entry = await self._quota.get(user_id)
        return _user_record_view(row, entry.total_bytes if entry else 0)

    async def find_user_by_app_username(self, app_username: str) -> dict[str, Any] | None:
        def _sync():
            from sqlalchemy import select

            from app.persistence.models import UserModel
            with self._sf() as s:
                row = s.execute(
                    select(UserModel).where(UserModel.app_username == app_username)
                ).scalar_one_or_none()
                if row is not None:
                    s.expunge(row)
                return row
        row = await asyncio.to_thread(_sync)
        if row is None:
            return None
        entry = await self._quota.get(row.id)
        return _user_record_view(row, entry.total_bytes if entry else 0)

    async def save_app_credentials(self, user_id: int, app_username: str,
                                   app_password_hash: str) -> None:
        await asyncio.to_thread(
            self._users.set_app_credentials, user_id, app_username, app_password_hash
        )

    async def get_usage(self, user_id: int) -> tuple[int, int | None]:
        def _limit() -> int | None:
            row = self._users.get_user(user_id)
            return None if row is None else row.data_limit_bytes
        entry = await self._quota.get(user_id)
        limit = await asyncio.to_thread(_limit)
        return (entry.total_bytes if entry else 0), limit

    # ---------------- account materialization ---------------- #
    def _materialize(self, user_id: int):
        """(driver, UserAccount) pairs for enabled & live cores only."""
        pairs = []
        rows = self._users.accounts_of(user_id, decrypt=True)
        for row in rows:
            core_id = row["core_id"]
            if not self._manager.is_enabled(core_id):
                continue
            try:
                driver = self._manager.get(core_id)
            except Exception:  # noqa: BLE001 — core not loaded: skip honestly
                continue
            account = UserAccount(
                user_id=user_id,
                username="",
                account_id=row["account_id"],
                protocol=row["protocol"],
                enabled=row["enabled"],
                settings=row["settings"],
            )
            pairs.append((driver, account))
        return pairs

    async def get_core_accounts(self, user_id: int):
        return await asyncio.to_thread(self._materialize, user_id)

    # ---------------- portal ---------------- #
    def _service_render(self, user_id: int):
        """Block C (C-1/C-8): the member service's render inputs.

        Returns ``(service_order, placeholder_json)``: the service's
        effectively-enabled rhosts as ordered ``(core_id, inbound_tag)``
        pairs (§1.6 — sort order, ties by rhost id, first occurrence
        wins for a repeated inbound) and the raw S-8 placeholder JSON.
        Service-less users get ``([], None)``; ANY failure also degrades
        to that — the pre-C-1 render — rather than breaking the sub.
        """
        try:
            from sqlalchemy import select

            from app.persistence.models import UserModel

            with self._sf() as s:
                service_id = s.execute(
                    select(UserModel.service_id)
                    .where(UserModel.id == user_id)).scalar_one_or_none()
            if not service_id:
                return [], None
            from app.platform import services as svc

            order: list[tuple[str, str]] = []
            seen: set[tuple[str, str]] = set()
            for entry in svc.service_rhosts(self._sf, service_id):
                rhost = entry["rhost"]
                if svc.rhost_effective_disabled(self._sf, rhost):
                    continue
                key = (rhost["core_id"], rhost["inbound_tag"])
                if key in seen:
                    continue
                seen.add(key)
                order.append(key)
            service = svc.get_service(self._sf, service_id) or {}
            return order, service.get("subscription_placeholder_settings")
        except Exception:  # noqa: BLE001 — render fail-safe (see docstring)
            return [], None

    def _admin_placeholder(self, user_id: int):
        """Per-admin placeholder policy for this user (admin × service,
        falling back to the admin's "*" policy). Stored in settings KV
        ``subscription_placeholders_by_admin``; fail-safe None."""
        try:
            from sqlalchemy import select

            from app.persistence.models import UserModel
            from app.platform import settings_kv

            with self._sf() as s:
                admin_id, service_id = s.execute(
                    select(UserModel.admin_id, UserModel.service_id)
                    .where(UserModel.id == user_id)).first() or (None, None)
            if not admin_id:
                return None
            store = settings_kv.load(
                self._sf, "subscription_placeholders_by_admin", {}) or {}
            per_admin = store.get(str(admin_id)) or {}
            policy = per_admin.get(str(service_id)) or per_admin.get("*")
            return policy if isinstance(policy, dict) and policy else None
        except Exception:  # noqa: BLE001 — render fail-safe
            return None

    async def get_subscription_context(self, user_id: int):
        record = await self.get_user_record(user_id)
        if record is None:
            return None
        username = str(record["username"])
        # Independent reads concurrently (speed pass).
        pairs, extras, service_render = await asyncio.gather(
            self.get_core_accounts(user_id),
            asyncio.to_thread(_legacy_subscription_extras, username),
            asyncio.to_thread(self._service_render, user_id))
        # enrich account identities for display
        for _, account in pairs:
            account.username = username
        # Marzban's lifetime_used_traffic = current counter + every reset
        used = int(record["used_bytes"] or 0)
        lifetime = used + extras["reset_used_bytes"] if "reset_used_bytes" in extras else None
        view = PortalUserView(
            user_id=user_id,
            username=username,
            status=record["status"],
            used_bytes=record["used_bytes"],
            data_limit_bytes=record["data_limit_bytes"],
            expire_at=record["expire_at"],
            online=record["online"],
            client_auth_mode=record.get("client_auth_mode"),
            note=record.get("note"),
            data_limit_reset_strategy=record.get("data_limit_reset_strategy") or "no_reset",
            lifetime_used_bytes=int(lifetime) if lifetime is not None else None,
            created_at=_aware(record.get("created_at")),
            online_at=_aware(record.get("online_at")),
            sub_updated_at=_aware(extras.get("sub_updated_at")),
            sub_last_user_agent=extras.get("sub_last_user_agent"),
            app_username=record.get("app_username"),
        )
        service_order, placeholder_json = service_render
        return SubscriptionContext(
            user=view, accounts=pairs,
            service_order=service_order,
            service_placeholder_settings=placeholder_json,
            admin_placeholder_settings=await asyncio.to_thread(
                self._admin_placeholder, user_id))
