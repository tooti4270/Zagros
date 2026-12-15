"""PortalService — assembles subscription pages from live driver descriptors."""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Protocol

from app.cores.base import BaseCoreDriver
from app.cores.delivery import (
    ArtifactKind,
    DeliveryArtifact,
    DeliveryContext,
    DeliverySection,
)
from app.cores.types import UserAccount
from app.portal.hostengine import HostSettingsEngine, delivery_variables
from app.portal.models import (
    ClientAuthMode,
    PageKind,
    PortalPage,
    PortalUserView,
)
from app.portal.settings_store import SettingsStore

logger = logging.getLogger(__name__)


@dataclass
class SubscriptionContext:
    """Everything the portal needs about one subscriber."""

    user: PortalUserView
    accounts: list[tuple[BaseCoreDriver, UserAccount]]
    # Block C (C-1, seam map §1.6): the member service's render order —
    # (core_id, inbound_tag) pairs in the service's enabled-rhost sort
    # order — plus the raw S-8 placeholder JSON (C-8). Both stay empty
    # for service-less users, whose render is byte-for-byte the pre-C-1
    # path.
    service_order: list[tuple[str, str]] = ()
    service_placeholder_settings: str | None = None
    # per-admin placeholder override (Rebecca: admin × service policy),
    # already resolved by the provider to one policy dict or None.
    admin_placeholder_settings: dict | None = None


class PortalDataProvider(Protocol):
    """Hexagonal port: the service never touches ORM/HTTP directly."""

    async def get_subscription_context(self, user_id: int) -> SubscriptionContext | None:
        """Return the user view + (driver, account) pairs, or None if unknown."""


class PortalService:
    """Builds :class:`PortalPage` respecting mode gates and honest failures."""

    def __init__(self, provider: PortalDataProvider, settings: SettingsStore,
                 *, host_store: Any | None = None) -> None:
        self._provider = provider
        self._settings = settings
        # (item 13): optional Host-Settings store — when absent
        # (tests, minimal boots) profiles pass through byte-identically.
        self._host_store = host_store
        self._host_engine = HostSettingsEngine()

    @staticmethod
    def delivery_context(settings, request_host: str | None) -> DeliveryContext:
        from urllib.parse import urlsplit

        # QR/client profiles may use an explicit public base, otherwise every
        # delivered endpoint follows the same normalized subscription origin.
        configured = str(settings.qr_base_url or settings.subscription_url_prefix or "").strip()
        host = ""
        if configured:
            parsed = urlsplit(configured if "://" in configured
                              else f"//{configured}")
            host = parsed.hostname or ""
        if not host:
            host = str(request_host or "").strip()
        return DeliveryContext(brand=settings.brand,
                               public_host=host or None)

    @staticmethod
    def _delivery_context(settings, request_host: str | None) -> DeliveryContext:
        """Compatibility alias for existing callers and tests."""
        return PortalService.delivery_context(settings, request_host)

    # ------------------------------------------------------------------ #
    # Block C — service render order (C-1) + S-8 overrides (C-8)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _effective_settings(settings, ctx: SubscriptionContext):
        """C-8: the member service's placeholder JSON merged over the
        global portal settings, per key. Fail-safe: any error keeps the
        global settings (a broken service JSON must never break a sub)."""
        if ctx.service_placeholder_settings:
            try:
                from app.platform.subscription_links import apply_service_overrides

                settings = apply_service_overrides(
                    settings, ctx.service_placeholder_settings)
            except Exception:  # noqa: BLE001 — render must not die on S-8
                logger.warning("service placeholder overrides failed; "
                               "falling back to global settings", exc_info=True)
        # per-admin override wins over service default over global
        # (Rebecca precedence). Rebecca policy keys: enabled/expired_remark/
        # limited_remark/disabled_remark.
        override = ctx.admin_placeholder_settings
        if isinstance(override, dict) and override:
            try:
                merged = settings.model_dump()
                if "enabled" in override:
                    merged["subscription_placeholder_enabled"] = bool(
                        override["enabled"])
                for key in ("subscription_placeholder_enabled",
                            "expired_remark", "limited_remark",
                            "disabled_remark"):
                    if override.get(key) is not None:
                        merged[key] = override[key]
                settings = type(settings).model_validate(merged).normalize()
            except Exception:  # noqa: BLE001 — fail-safe to service/global
                logger.warning("admin placeholder override failed",
                               exc_info=True)
        return settings

    @staticmethod
    def placeholder_remark(user, settings) -> str:
        """Rendered expired/limited/disabled message, or "" when the user
        is usable / placeholders are off. Variables render live through
        the same delivery_variables set host remarks use."""
        status = str(getattr(user, "status", "") or "").lower()
        # Live derivation: a user past expiry / at the data cap is expired/
        # limited NOW, even if the periodic review job has not flipped the
        # stored status yet — the subscription must not leak real configs
        # in that window.
        from datetime import datetime, timezone

        expire_at = getattr(user, "expire_at", None)
        if status in ("active", "on_hold") and expire_at is not None:
            exp = expire_at if expire_at.tzinfo else expire_at.replace(
                tzinfo=timezone.utc)
            if exp <= datetime.now(timezone.utc):
                status = "expired"
        limit = getattr(user, "data_limit_bytes", None)
        if status == "active" and limit and \
                (getattr(user, "used_bytes", 0) or 0) >= limit:
            status = "limited"
        if status not in ("expired", "limited", "disabled"):
            return ""
        if not getattr(settings, "subscription_placeholder_enabled", True):
            return ""
        template = {
            "expired": settings.expired_remark,
            "limited": settings.limited_remark,
            "disabled": settings.disabled_remark,
        }[status]
        from app.portal.hostengine import render_host_remark

        return (render_host_remark(template, delivery_variables(user))
                or template)

    @staticmethod
    def placeholder_link(remark: str) -> str:
        """One dummy, clearly-named config (Rebecca shape): clients show
        the message as a config name instead of an empty subscription.
        It dials 127.0.0.1:1 — deliberately unusable, never a real server."""
        import base64
        import json as _json

        payload = {"add": "127.0.0.1", "aid": "0", "host": "",
                   "id": "00000000-0000-0000-0000-000000000000",
                   "net": "tcp", "path": "", "port": "1", "ps": remark,
                   "scy": "auto", "tls": "", "type": "none", "v": "2"}
        return "vmess://" + base64.b64encode(
            _json.dumps(payload, ensure_ascii=False).encode()).decode()

    @staticmethod
    def _rank_map(ctx: SubscriptionContext) -> dict[tuple[str, str], int]:
        return {pair: i for i, pair in enumerate(ctx.service_order)}

    def _order_sections(self, pairs: list[tuple[str, DeliverySection]],
                        ctx: SubscriptionContext) -> list[DeliverySection]:
        """C-1 (§1.6): stable-sort sections — and artifacts inside a
        merged section — by the service's rhost order. Service-less
        users (empty order) keep the provider order untouched."""
        if not ctx.service_order:
            return [section for _, section in pairs]
        ranks = self._rank_map(ctx)
        fallback = len(ranks)

        def artifact_rank(core_id: str, section: DeliverySection,
                          artifact: DeliveryArtifact) -> int:
            tag = artifact.inbound_tag or section.inbound_tag
            if not tag:
                return fallback
            return ranks.get((core_id, tag), fallback)

        def section_rank(pair: tuple[str, DeliverySection]) -> int:
            core_id, section = pair
            if not section.inbound_tag:
                return fallback
            return ranks.get((core_id, section.inbound_tag), fallback)

        for core_id, section in pairs:
            section.artifacts = sorted(
                section.artifacts,
                key=lambda a: artifact_rank(core_id, section, a))
        return [section for _, section in sorted(pairs, key=section_rank)]

    async def _expand_hosts(self, core_id: str, profile, variables):
        """Widen one delivery profile through the admin's Host Settings
        (item 13).  The built-in xray core is SKIPPED — its links are
        already expanded per legacy host entry by the driver itself
        (Marzban-parity path); layering core_hosts over it would double
        every link.  Cores without entries pass through unchanged."""
        if self._host_store is None or core_id == "xray":
            return profile
        entries = await self._host_store.list_grouped(core_id)
        if not entries:
            return profile
        return self._host_engine.expand(profile, entries, variables)

    async def build_page(self, user_id: int, *, lang: str | None = None,
                         public_host: str | None = None) -> PortalPage | None:
        ctx = await self._provider.get_subscription_context(user_id)
        if ctx is None:
            return None
        settings = await self._settings.get_portal_settings()
        settings = self._effective_settings(settings, ctx)
        page_lang = (lang or settings.default_lang or "fa").split("-")[0]
        direction = "rtl" if page_lang in ("fa", "ar", "he") else "ltr"

        mode = ctx.user.client_auth_mode or settings.client_auth_mode
        if mode is ClientAuthMode.APPLICATION_LOGIN:
            # Mode 2: not a single byte of configuration material is emitted.
            return PortalPage(
                kind=PageKind.APP_DOWNLOAD,
                brand=settings.brand,
                app_name=settings.app_name,
                title=settings.portal_title,
                lang=page_lang, direction=direction,
                user=ctx.user.model_copy(update={"client_auth_mode": mode}),
                sections=[],
                apps=list(settings.app_downloads),
                support_url=settings.support_url,
            )

        remark = self.placeholder_remark(ctx.user, settings)
        if remark:
            return PortalPage(
                kind=PageKind.PORTAL, brand=settings.brand,
                app_name=settings.app_name, title=settings.portal_title,
                lang=page_lang, direction=direction, user=ctx.user,
                sections=[DeliverySection(
                    protocol="placeholder", title=remark, engine="",
                    artifacts=[DeliveryArtifact(
                        kind=ArtifactKind.LINK, label=remark,
                        content=self.placeholder_link(remark))])],
                apps=list(settings.app_downloads),
                support_url=settings.support_url, notes=[remark])
        section_pairs: list[tuple[str, DeliverySection]] = []
        notes: list[str] = []
        variables = delivery_variables(ctx.user)
        delivery_context = self.delivery_context(settings, public_host)
        for driver, account in ctx.accounts:
            try:
                profile = await driver.describe_delivery(account, delivery_context)
                profile = await self._expand_hosts(driver.metadata.id, profile, variables)
            except Exception as exc:  # noqa: BLE001 — honesty: show, don't crash the page
                logger.warning("delivery description failed for core %s: %s",
                               driver.metadata.id, exc)
                section_pairs.append((driver.metadata.id, DeliverySection(
                    protocol=account.protocol,
                    title=driver.metadata.name,
                    engine="",
                    artifacts=[DeliveryArtifact(
                        kind=ArtifactKind.NOTE,
                        label="Temporarily unavailable",
                        note="This service is temporarily unavailable; the panel "
                             "could not assemble its configuration right now.",
                    )],
                    note=f"Reported honestly instead of hidden: {exc.__class__.__name__}",
                )))
                continue
            for section in profile.sections:
                section.title = f"{settings.brand} · {section.title}" if not section.title.startswith(settings.brand) else section.title
            section_pairs.extend(
                (profile.core_id, section) for section in profile.sections)
            if profile.note:
                notes.append(profile.note)

        return PortalPage(
            kind=PageKind.PORTAL,
            brand=settings.brand,
            app_name=settings.app_name,
            title=settings.portal_title,
            lang=page_lang, direction=direction,
            user=ctx.user,
            sections=self._order_sections(section_pairs, ctx),
            apps=list(settings.app_downloads),
            support_url=settings.support_url,
            notes=notes,
        )

    async def describe_file(self, user_id: int, core_id: str, tag: str, *,
                            public_host: str | None = None
                            ) -> tuple[str, str, str] | None:
        """One FILE artifact's (content, filename, mime) — or None.

        Serves the ``zagros-file:`` markers ``build_links`` emits: same
        account set, same delivery profiles, matched on the raw
        ``inbound_tag`` (matching pre-host-expansion keeps multi-host cores
        at one file per listener). Application-login users get nothing —
        same quarantine as the link list.
        """
        ctx = await self._provider.get_subscription_context(user_id)
        if ctx is None:
            return None
        settings = await self._settings.get_portal_settings()
        mode = ctx.user.client_auth_mode or settings.client_auth_mode
        if mode is ClientAuthMode.APPLICATION_LOGIN:
            return None
        settings = self._effective_settings(settings, ctx)
        if self.placeholder_remark(ctx.user, settings):
            return None
        delivery_context = self.delivery_context(settings, public_host)
        for driver, account in ctx.accounts:
            if driver.metadata.id != core_id or not account.enabled:
                continue
            # A user may hold SEVERAL accounts in one core family (e.g.
            # amneziawg + wireguard): the named tag may belong to any of
            # them, so a miss — or a broken sibling account — must move
            # on to the next account, never abort the lookup.
            try:
                profile = await driver.describe_delivery(account, delivery_context)
            except Exception:  # noqa: BLE001 — try the next account
                continue
            for section_index, section in enumerate(profile.sections):
                want = section.inbound_tag or f"section-{section_index}"
                if want != tag:
                    continue
                for artifact in section.artifacts:
                    if (artifact.kind is ArtifactKind.FILE
                            and artifact.content):
                        return (artifact.content,
                                artifact.filename or f"{core_id}-{tag}.bin",
                                artifact.mime or "application/octet-stream")
        return None

    async def _describe_all(self, ctx: SubscriptionContext, settings,
                            public_host: str | None):
        """Every enabled account's delivery profile, concurrently.

        Returns ``[(driver, account, profile|None, exc|None)]`` in
        provider order; a broken core yields ``(…, None, exc)`` so each
        caller reports it honestly instead of crashing the whole list.
        Host Settings expansion is applied exactly as the portal does.
        """
        import asyncio

        variables = delivery_variables(ctx.user)
        delivery_context = self.delivery_context(settings, public_host)

        async def _describe(driver, account):
            try:
                profile = await driver.describe_delivery(
                    account, delivery_context)
                profile = await self._expand_hosts(
                    driver.metadata.id, profile, variables)
                return driver, account, profile, None
            except Exception as exc:  # noqa: BLE001 — honest, never crash
                return driver, account, None, exc

        enabled = [(d, a) for d, a in ctx.accounts if a.enabled]
        return list(await asyncio.gather(
            *(_describe(d, a) for d, a in enabled)))

    # Protocols whose delivery is a FILE/FIELDS artifact, never a share
    # link, and which the companion app consumes from the sales-panel
    # envelope (APP-PROTOCOL-AUDIT finding 7): WG/AWG .conf text and
    # OpenConnect credentials run in-app; the OpenVPN .ovpn profile is
    # delivered as copy/deep-link material (no OpenVPN engine in the
    # app). Everything else already reaches the app as a LINK, so it
    # is not duplicated here.
    APP_DELIVERY_PROTOCOLS = frozenset(
        {"wireguard", "amneziawg", "openconnect", "ovpn", "openvpn",
         # FIELDS/FILE-only protocols that previously never reached
         # the app envelope at all: IKEv2 (fields + CA file), MASQUE
         # (fields + Xray JSON file), SoftEther transports (fields).
         "ikev2", "masque", "softether", "l2tp", "l2tp_raw", "sstp",
         "etherip"})

    async def build_app_delivery(
            self, user_id: int, *,
            public_host: str | None = None,
    ) -> tuple[list[dict], list[str]] | None:
        """FILE/FIELDS sections for the companion-app envelope.

        ``build_links`` only ever returns LINK artifacts, so WireGuard/
        AmneziaWG (.conf FILE), OpenConnect (FIELDS) and OpenVPN
        (.ovpn FILE + auth FIELDS) never reached the app at all. This
        returns those sections serialized (``sections, notes``) for the
        authenticated admin/bridge surface — the sales panel turns them
        into envelope entries. It must never be exposed unauthenticated:
        contents are live private keys and passwords.

        The application-login quarantine does NOT apply: that gate
        guards the ambient subscription link, while this IS the app
        delivery channel (same reasoning as ``portal_links`` bypassing
        the gate for the operator surface). The expired/limited/
        disabled placeholder gate DOES apply — a placeholder user gets
        no real configuration material through any channel.
        """
        ctx = await self._provider.get_subscription_context(user_id)
        if ctx is None:
            return None
        settings = await self._settings.get_portal_settings()
        settings = self._effective_settings(settings, ctx)
        if self.placeholder_remark(ctx.user, settings):
            return [], []
        section_pairs: list[tuple[str, DeliverySection]] = []
        notes: list[str] = []
        for driver, account, profile, exc in await self._describe_all(
                ctx, settings, public_host):
            if exc is not None:
                detail = str(exc).strip().replace("\n", " ")
                reason = f" — {detail[:160]}" if detail else ""
                notes.append(
                    f"{account.protocol}: temporarily unavailable "
                    f"({exc.__class__.__name__}){reason}")
                continue
            for section in profile.sections:
                if str(section.protocol).lower() \
                        in self.APP_DELIVERY_PROTOCOLS:
                    section_pairs.append((profile.core_id, section))
            if profile.note:
                notes.append(profile.note)
        core_by_section = {id(section): core_id
                           for core_id, section in section_pairs}
        sections: list[dict] = []
        for section in self._order_sections(section_pairs, ctx):
            sections.append({
                "core_id": core_by_section.get(id(section), ""),
                "protocol": section.protocol,
                "title": section.title,
                "engine": section.engine,
                "inbound_tag": section.inbound_tag,
                "transport": section.transport,
                "note": section.note,
                "artifacts": [{
                    "kind": str(artifact.kind),
                    "label": artifact.label,
                    "content": artifact.content,
                    "filename": artifact.filename,
                    "mime": artifact.mime,
                    "note": artifact.note,
                    "inbound_tag": artifact.inbound_tag,
                    "fields": [{
                        "key": field.key, "label": field.label,
                        "value": field.value, "secret": field.secret,
                    } for field in artifact.fields],
                } for artifact in section.artifacts],
            })
        return sections, notes

    async def build_links(self, user_id: int, *,
                          public_host: str | None = None,
                          token: str | None = None,
                          bypass_mode_gate: bool = False,
                          ) -> tuple[list[str], list[str]] | None:
        """Every share-link the user's cores can produce — the multi-core
        subscription payload for non-browser clients (v2rayNG, Streisand,
        sing-box for Android...).

        Returns ``(links, notes)`` — every LINK artifact across ALL
        (driver, account) pairs. FIELDS artifacts (L2TP/SSTP credentials)
        have no standard URL form; they stay on the HTML portal instead of
        being fabricated into pseudo links, and the drivers' honest notes
        are returned so the caller can state why (never silently dropped).
        FILE artifacts (OpenVPN/WireGuard profiles) are served by the
        per-file download endpoint; when the caller's subscription
        ``token`` is known, one ``zagros-file:`` marker note per file is
        emitted (a same-server relative path the Zagros app resolves and
        fetches; generic clients read it as a comment and the
        clash/sing-box renderers strip it).
        """
        from urllib.parse import quote

        ctx = await self._provider.get_subscription_context(user_id)
        if ctx is None:
            return None
        settings = await self._settings.get_portal_settings()
        settings = self._effective_settings(settings, ctx)
        mode = ctx.user.client_auth_mode or settings.client_auth_mode
        if mode is ClientAuthMode.APPLICATION_LOGIN and not bypass_mode_gate:
            # Mode 2 quarantine: not a single byte of configuration material —
            # same gate as the portal page, enforced on the raw list too.
            # The QR enrollment page passes bypass_mode_gate=True: a
            # reseller/admin-issued activation ticket is an explicit,
            # audited, TTL-bounded delivery decision for exactly one user,
            # which the ambient-subscription quarantine must not swallow.
            return [], []
        remark = self.placeholder_remark(ctx.user, settings)
        if remark:
            return [self.placeholder_link(remark)], [remark]
        links: list[str] = []
        ranked_links: list[tuple[int, int, str]] = []
        ranks = self._rank_map(ctx)
        notes: list[str] = []
        # Per-account delivery concurrently (speed pass): a user with
        # accounts in 15 cores paid every driver's describe+host-expand
        # sequentially on every clients-list/subscription read. Order
        # and per-account failure isolation are preserved exactly.
        described = await self._describe_all(ctx, settings, public_host)
        for driver, account, profile, exc in described:
            if exc is not None:
                # Name alone ("CoreError") tells an operator nothing; carry a
                # short reason so "why is this protocol missing?" is answerable
                # from the subscription itself. Kept short: this text is
                # user-visible.
                detail = str(exc).strip().replace("\n", " ")
                reason = f" — {detail[:160]}" if detail else ""
                notes.append(
                    f"{account.protocol}: temporarily unavailable "
                    f"({exc.__class__.__name__}){reason}")
                continue
            for section_index, section in enumerate(profile.sections):
                for artifact in section.artifacts:
                    if artifact.kind is ArtifactKind.LINK and artifact.content:
                        if ranks:
                            tag = artifact.inbound_tag or section.inbound_tag
                            rank = (ranks.get((driver.metadata.id, tag),
                                              len(ranks))
                                    if tag else len(ranks))
                            ranked_links.append(
                                (rank, len(ranked_links), artifact.content))
                        else:
                            links.append(artifact.content)
                    elif (artifact.kind is ArtifactKind.FILE and token
                            and artifact.content):
                        tag = section.inbound_tag or f"section-{section_index}"
                        notes.append(
                            "zagros-file: "
                            f"/sub/file/{token}/{driver.metadata.id}/"
                            f"{quote(str(tag), safe='')}")
                    elif artifact.note:
                        notes.append(f"{section.title}: {artifact.note}")
            if profile.note:
                notes.append(profile.note)
        if ranks:
            links = [content for _, _, content in
                     sorted(ranked_links, key=lambda item: (item[0], item[1]))]
        return links, notes
