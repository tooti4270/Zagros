"""CoreManager — the single orchestration point every VPN core goes through.

Responsibilities:
  * lifecycle state machine per core (install → start/stop/restart → uninstall)
  * state persistence behind the :class:`CoreStateStore` port (DIP)
  * fan-out user provisioning across cores with per-core results
  * usage / online-device aggregation (capability-gated)
  * health monitoring loop + domain events

Nothing in the rest of the panel talks to a driver directly.
"""
from __future__ import annotations

import asyncio
import copy
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol

from app.cores.base import BaseCoreDriver
from app.cores.events import Event, EventBus
from app.cores.exceptions import (
    CapabilityNotSupportedError,
    CoreNotFoundError,
    CoreStateError,
    DriverNotFoundError,
    ListenerCollisionError,
)
from app.cores.registry import get_driver_class
from app.cores.types import (
    Capability,
    CoreState,
    CoreStatus,
    DeviceSession,
    HealthStatus,
    ListenerClaim,
    ProvisionResult,
    UsageRecord,
    UserAccount,
)

logger = logging.getLogger("zagros.cores.manager")

SettingsProvider = Callable[[str], Awaitable[dict[str, Any]]]
SettingsTransform = Callable[[str, dict[str, Any]], dict[str, Any]]
# Flush-and-hold gate factory: core_id -> async context manager that
# bills the core's uncollected usage tail before a destructive op and
# holds the recorder pass lock across it (app.platform.usage_recorder
# .destructive_core_op, injected by the runtime — app.cores must not
# import app.platform).
UsageFlushGate = Callable[[str], Any]

# Cores the panel itself is made of — attached automatically at boot, never
# persisted in the platform store and never removable/disablable through the
# core-management surface (their binaries and lifecycle belong to the panel;
# "uninstall xray" would delete the panel's own engine). The guard lives at
# manager level so every caller (admin API, host CLI, studio, tests) gets the
# same honest refusal. Start/stop/restart stay allowed — those are real admin
# operations on the built-in engine, same as the legacy "restart core".
BUILTIN_CORE_IDS: frozenset[str] = frozenset({"xray"})


class CoreStateStore(Protocol):
    """Port: persistence of installed cores. Implemented by an SQLAlchemy
    adapter (fase 3) and by in-memory fakes (tests)."""

    async def load(self) -> dict[str, dict[str, Any]]:
        """Return ``{core_id: {"state": str, "enabled": bool, "settings": dict}}``."""
        ...

    async def save_state(
        self,
        core_id: str,
        *,
        state: CoreState,
        enabled: bool,
        settings: dict[str, Any] | None = None,
    ) -> None:
        ...

    async def remove(self, core_id: str) -> None:
        ...


class CoreManager:
    """Orchestrates installed core instances. Async-first, lock-guarded."""

    def __init__(
        self,
        store: CoreStateStore,
        bus: EventBus | None = None,
        settings_provider: SettingsProvider | None = None,
        builtin_core_ids: frozenset[str] | None = None,
        settings_transform: SettingsTransform | None = None,
        usage_flush_gate: UsageFlushGate | None = None,
    ) -> None:
        self._store = store
        self._builtin_core_ids = (BUILTIN_CORE_IDS if builtin_core_ids is None
                                  else frozenset(builtin_core_ids))
        self._bus = bus or EventBus()
        self._settings_provider = settings_provider
        self._settings_transform = settings_transform
        self._usage_flush_gate = usage_flush_gate
        self._drivers: dict[str, BaseCoreDriver] = {}
        self._states: dict[str, CoreState] = {}
        self._enabled: dict[str, bool] = {}
        self._applied_documents: dict[str, dict[str, Any]] = {}
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._monitor_task: asyncio.Task | None = None
        # Status probe cache (speed pass): a probe can cost seconds
        # (SoftEther = vpncmd subprocesses) and the dashboard polls
        # snapshot+cores every 8 s, so probes are singleflighted and
        # served stale-while-revalidate. Lifecycle decisions never read
        # this cache — they call driver.status() directly; every state
        # transition invalidates the entry (see _set_state).
        self._status_cache: dict[str, tuple[float, CoreStatus]] = {}
        self._status_inflight: dict[str, asyncio.Task] = {}
        self._status_refresher: asyncio.Task | None = None

    # ------------------------------------------------------------------ #
    # boot / inventory
    # ------------------------------------------------------------------ #
    async def boot(self) -> None:
        """Rehydrate managed cores from the store (called at app startup)."""
        saved = await self._store.load()
        for core_id, record in saved.items():
            try:
                cls = get_driver_class(core_id)
            except DriverNotFoundError:
                logger.warning(
                    "Persisted core '%s' has no registered driver; skipping.", core_id
                )
                continue
            settings = dict(record.get("settings") or {})
            if self._settings_transform is not None:
                settings = self._settings_transform(core_id, settings)
            self._drivers[core_id] = cls(settings=settings)
            state = CoreState(record.get("state", CoreState.INSTALLED.value))
            # a panel reboot means we must re-verify by starting; never trust RUNNING
            self._states[core_id] = (
                CoreState.STOPPED
                if state in (CoreState.RUNNING, CoreState.STARTING,
                             CoreState.STOPPING)
                else state
            )
            self._enabled[core_id] = bool(record.get("enabled", True))

        # Built-ins are part of the panel, not add-ons: their binary ships
        # with it and they cannot be uninstalled. Attaching them only when a
        # persisted row happened to exist left a fresh install reporting zero
        # cores while the engine was running, so every xray-backed
        # subscription rendered "no inbound is available for protocol ..."
        # until an admin pressed Install on a core that was already there.
        for core_id in sorted(self._builtin_core_ids):
            if core_id in self._drivers:
                continue
            try:
                cls = get_driver_class(core_id)
            except DriverNotFoundError:
                logger.warning(
                    "Built-in core '%s' has no registered driver; skipping.",
                    core_id)
                continue
            settings: dict[str, Any] = {}
            if self._settings_transform is not None:
                settings = self._settings_transform(core_id, settings)
            self._drivers[core_id] = cls(settings=settings)
            # The legacy application lifespan owns the process, so record it
            # as installed-but-not-started here and let start_enabled() skip
            # it exactly as it already does for persisted built-in rows.
            self._states[core_id] = CoreState.INSTALLED
            self._enabled[core_id] = True

        logger.info("CoreManager boot: %d core(s) loaded.", len(self._drivers))

    def list_cores(self) -> list[str]:
        return sorted(self._drivers)

    def attach(
        self,
        core_id: str,
        driver: BaseCoreDriver,
        *,
        enabled: bool = True,
        state: CoreState = CoreState.INSTALLED,
    ) -> None:
        """Attach an already-constructed driver instance.

        Used by dependency-injected wiring (custom backends) and tests.
        """
        self._drivers[core_id] = driver
        self._states[core_id] = state
        self._enabled[core_id] = enabled
        self.invalidate_status(core_id)

    def is_enabled(self, core_id: str) -> bool:
        return self._enabled.get(core_id, False)

    def state_of(self, core_id: str) -> CoreState:
        """Lifecycle state of an attached core (LOADED when unknown)."""
        return self._states.get(core_id, CoreState.LOADED)

    def get(self, core_id: str) -> BaseCoreDriver:
        try:
            return self._drivers[core_id]
        except KeyError:
            raise CoreNotFoundError(core_id) from None

    async def _resolve_settings(self, core_id: str) -> dict[str, Any]:
        if self._settings_provider is None:
            return {}
        return await self._settings_provider(core_id)

    def _gate(self, core_id: str):
        """Destructive-op usage flush gate for ``core_id``.

        Every operation that can reset a core's in-memory counters —
        stop/restart, studio apply, uninstall, update, account sync
        and per-account create/update/delete/suspend/resume (drivers
        may restart the daemon to apply them) — runs inside this gate
        so the uncollected tail since the last 60 s sweep is billed
        first. Without an injected gate (tests, standalone manager)
        it is a no-op.
        """
        if self._usage_flush_gate is None:
            from contextlib import nullcontext

            return nullcontext()
        return self._usage_flush_gate(core_id)

    # ------------------------------------------------------------------ #
    # install / uninstall / update / enable
    # ------------------------------------------------------------------ #
    async def install_core(
        self, core_id: str, settings: dict[str, Any] | None = None, *, enabled: bool = True
    ) -> CoreState:
        async with self._locks[core_id]:
            if core_id in self._drivers:
                raise CoreStateError(f"Core '{core_id}' is already installed.")
            cls = get_driver_class(core_id)  # KeyError -> DriverNotFoundError
            effective_settings = dict(settings or await self._resolve_settings(core_id))
            if self._settings_transform is not None:
                effective_settings = self._settings_transform(core_id, effective_settings)
            driver = cls(settings=effective_settings)
            self._drivers[core_id] = driver
            self._states[core_id] = CoreState.LOADED
            self._enabled[core_id] = enabled
            try:
                await driver.install()
            except CapabilityNotSupportedError:
                pass  # binary managed externally (e.g. by the OS); nothing to do
            except Exception:
                self._drivers.pop(core_id, None)
                self._states.pop(core_id, None)
                self._enabled.pop(core_id, None)
                raise
            await self._set_state(core_id, CoreState.INSTALLED)
            await self._store.save_state(
                core_id,
                state=self._states[core_id],
                enabled=enabled,
                settings=driver.settings,
            )
            logger.info("Core '%s' installed.", core_id)
            return self._states[core_id]

    async def uninstall_core(self, core_id: str, *, purge: bool = False, force: bool = False) -> None:
        if core_id in self._builtin_core_ids:
            raise CoreStateError(
                f"Core '{core_id}' is the panel's built-in engine and cannot be "
                "uninstalled — it is not a managed add-on. You may start/stop/"
                "restart it, but its binary and data belong to the panel."
            )
        # shared-feature guard: refuse to uninstall a provider others require
        dependents = self.dependents(core_id)
        if dependents and not force:
            raise CoreStateError(
                f"Core '{core_id}' provides features required by {dependents}; "
                f"uninstall those first or pass force=True."
            )
        async with self._locks[core_id], self._gate(core_id):
            driver = self.get(core_id)
            if self._states[core_id] == CoreState.RUNNING:
                await self._transition(core_id, driver, CoreState.STOPPING, CoreState.STOPPED, driver.stop)
            try:
                await driver.uninstall(purge=purge)
            except CapabilityNotSupportedError:
                pass
            await self._set_state(core_id, CoreState.UNINSTALLED)
            self._drivers.pop(core_id, None)
            self._states.pop(core_id, None)
            self._enabled.pop(core_id, None)
            await self._store.remove(core_id)
            logger.info("Core '%s' uninstalled (purge=%s).", core_id, purge)

    # ------------------------------------------------------------------ #
    # shared-feature dependencies (provides/requires)
    # ------------------------------------------------------------------ #
    def dependents(self, core_id: str) -> list[str]:
        """Installed cores whose ``requires`` overlap this core's ``provides``."""
        try:
            provider = self.get(core_id)
        except CoreNotFoundError:
            return []
        return sorted(
            cid
            for cid, driver in self._drivers.items()
            if cid != core_id and driver.metadata.requires & provider.metadata.provides
        )

    def dependency_report(self, core_id: str) -> dict[str, Any]:
        """Which requires are satisfied by which core, and which are missing
        (missing may still be fine if the host OS provides them — reported,
        not enforced)."""
        driver = self.get(core_id)
        providers: dict[str, str | None] = {}
        missing: list[str] = []
        for feat in sorted(driver.metadata.requires):
            owner = next(
                (
                    cid
                    for cid, other in self._drivers.items()
                    if cid != core_id and feat in other.metadata.provides
                ),
                None,
            )
            providers[feat] = owner
            if owner is None:
                missing.append(feat)
        return {"requires": sorted(driver.metadata.requires), "provided_by": providers, "missing": missing}

    async def update_core(self, core_id: str, version: str | None = None) -> str:
        async with self._locks[core_id], self._gate(core_id):
            driver = self.get(core_id)
            new_version = await driver.update(version)
            self.invalidate_status(core_id)
            logger.info("Core '%s' updated to %s.", core_id, new_version)
            return new_version

    async def enable_core(self, core_id: str) -> None:
        self.get(core_id)
        self._enabled[core_id] = True
        self.invalidate_status(core_id)
        await self._store.save_state(core_id, state=self._states[core_id], enabled=True)

    async def disable_core(self, core_id: str) -> None:
        if core_id in self._builtin_core_ids:
            raise CoreStateError(
                f"Core '{core_id}' is the panel's built-in engine and cannot be "
                "disabled through core management — hiding it would silently "
                "drop its users from delivery while the engine keeps serving "
                "them. Stop it explicitly if that is what you intend."
            )
        if self._states.get(core_id) == CoreState.RUNNING:
            await self.stop_core(core_id)
        async with self._locks[core_id]:
            self.get(core_id)
            self._enabled[core_id] = False
            await self._store.save_state(core_id, state=self._states[core_id], enabled=False)

    # ------------------------------------------------------------------ #
    # start / stop / restart + state machine
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # listener-claim enforcement (bug hunt §3 M5 — Block C, C-5)
    # ------------------------------------------------------------------ #
    async def _listener_claims(self, core_id: str) -> list[ListenerClaim]:
        """Best-effort claim snapshot: a driver that cannot report its
        claims must not wedge unrelated lifecycle work, so failures read
        as 'no claims' and are logged."""
        driver = self._drivers.get(core_id)
        if driver is None:
            return []
        try:
            return list(await driver.listener_claims())
        except Exception:  # noqa: BLE001 — introspection, not authority
            logger.warning("listener_claims failed for core %s",
                           core_id, exc_info=True)
            return []

    async def _other_claims(self, core_id: str, *,
                            running_only: bool = False,
                            ) -> dict[str, list[ListenerClaim]]:
        out: dict[str, list[ListenerClaim]] = {}
        for other_id in self._drivers:
            if other_id == core_id:
                continue
            if running_only:
                if self._states.get(other_id) is not CoreState.RUNNING:
                    continue
            elif not self._enabled.get(other_id, False):
                continue
            claims = await self._listener_claims(other_id)
            if claims:
                out[other_id] = claims
        return out

    @staticmethod
    def _claim_key(claim: ListenerClaim) -> tuple:
        return (claim.core_id, claim.protocol.lower(),
                claim.transport.lower(), (claim.address or "").strip(),
                claim.port)

    @staticmethod
    def _describe_claim(claim: ListenerClaim) -> str:
        return (f"core '{claim.core_id}' inbound '{claim.label}' "
                f"({claim.protocol}/{claim.transport} "
                f"{claim.address}:{claim.port})")

    def _find_collisions(self, new_claims: list[ListenerClaim],
                         others: dict[str, list[ListenerClaim]],
                         ) -> list[tuple[ListenerClaim, ListenerClaim]]:
        collisions: list[tuple[ListenerClaim, ListenerClaim]] = []
        for claim in new_claims:
            for other_claims in others.values():
                for other in other_claims:
                    if claim.conflicts_with(other):
                        collisions.append((claim, other))
        return collisions

    def _collision_message(self,
                           collisions: list[tuple[ListenerClaim, ListenerClaim]],
                           ) -> str:
        parts = [
            f"{self._describe_claim(mine)} conflicts with "
            f"{self._describe_claim(theirs)}"
            for mine, theirs in collisions
        ]
        return "Listener collision: " + "; ".join(parts)

    async def apply_studio_document(self, core_id: str,
                                    document: dict[str, Any]) -> None:
        """Serialize studio materialization with lifecycle operations and
        persist driver-mutated settings on the same core-state row.

        Service drivers (WireGuard/OpenVPN/SSH/SoftEther) translate studio
        fields into their settings. Previously those mutations lived only in
        memory: panel restart reloaded stale ports/PSKs/endpoint hosts even
        though the studio document itself survived. This is the single
        orchestration boundary for apply vs start/stop/restart races.
        """
        async with self._locks[core_id], self._gate(core_id):
            driver = self.get(core_id)
            hook = getattr(driver, "apply_studio_document", None)
            if hook is None:
                raise CapabilityNotSupportedError(
                    core_id, "studio_document_apply")
            state_before = self._states[core_id]
            # §3 M5 (C-5): snapshot listener claims BEFORE the apply so a
            # collision introduced by THIS document can be told apart
            # from pre-existing ones (which must not block unrelated
            # edits), and capture the previous document for rollback.
            claims_before = await self._listener_claims(core_id)
            others_before = await self._other_claims(core_id)
            # Snapshot host-bound sockets BEFORE the hook binds anything:
            # a NEW claim whose port was already bound by a process
            # outside the panel (DNS stub on UDP 53, system sshd, ...)
            # would materialize fine and fail at bind time. Refuse it
            # up front, with the same rollback as a model collision.
            from app.cores.hostports import (
                bound_sockets,
                candidate_claims,
                host_conflicts,
            )

            bound_before = await asyncio.to_thread(bound_sockets)
            previous_doc: dict[str, Any] | None = None
            cached_doc = self._applied_documents.get(core_id)
            if cached_doc is not None:
                previous_doc = copy.deepcopy(cached_doc)
            else:
                export = getattr(driver, "export_config_document", None)
                if callable(export):
                    try:
                        exported = export()
                        if asyncio.iscoroutine(exported):
                            exported = await exported
                        if isinstance(exported, dict):
                            previous_doc = copy.deepcopy(exported)
                    except Exception:  # noqa: BLE001 — rollback source only
                        logger.warning(
                            "export_config_document failed for core %s; "
                            "collision rollback will be unavailable",
                            core_id, exc_info=True)
            modelled_before = {(str(c.transport or "tcp").lower(), c.port)
                               for c in claims_before}
            for other_claims in others_before.values():
                modelled_before.update(
                    (str(c.transport or "tcp").lower(), c.port)
                    for c in other_claims)
            # Inbounds the previous document already declared are the
            # panel's own listeners even when the driver's live claims
            # under-report them (settings/document drift) — only claims
            # NEW to this document can be foreign-bound.
            previous_candidates = candidate_claims(
                core_id, previous_doc or {})
            modelled_before.update(
                (str(c.transport or "tcp").lower(), c.port)
                for c in previous_candidates)
            previous_keys = {(c.label, str(c.transport).lower(), c.port)
                             for c in previous_candidates}
            new_candidates = [
                c for c in candidate_claims(core_id, document)
                if (c.label, str(c.transport).lower(), c.port)
                not in previous_keys]
            # Pre-materialize refusal: a running core would fail inside
            # its driver with raw engine logs (and may leave the
            # rejected config rendered on disk), so a foreign-bound
            # candidate port is refused before the hook ever runs.
            foreign = host_conflicts(
                new_candidates, bound_before, modelled_before)
            if foreign:
                raise ListenerCollisionError("; ".join(foreign))
            try:
                await hook(document)
            except Exception:
                # A live apply may need to recreate an interface/process. If
                # that fails, do not preserve a stale RUNNING record while the
                # listener is physically gone; the boot report/repair command
                # must see the real blocker.
                try:
                    actual = await driver.status()
                except Exception:
                    actual = None
                if (state_before is CoreState.RUNNING and
                        (actual is None or actual.state is not CoreState.RUNNING)):
                    await self._set_state(core_id, CoreState.ERROR)
                raise

            # §3 M5 (C-5): reject a document whose NEW listener claims
            # collide with another enabled core's claims. The hook has
            # already materialized the document, so roll back to the
            # previous document before raising — the panel must never be
            # left serving a configuration it just rejected.
            claims_after = await self._listener_claims(core_id)
            before_keys = {self._claim_key(c) for c in claims_before}
            new_claims = [c for c in claims_after
                          if self._claim_key(c) not in before_keys]
            collisions = self._find_collisions(new_claims, others_before)
            from app.cores.hostports import host_conflicts

            foreign = host_conflicts(
                new_claims, bound_before, modelled_before)
            if collisions or foreign:
                parts = []
                if collisions:
                    parts.append(self._collision_message(collisions))
                parts.extend(foreign)
                message = "; ".join(parts)
                if previous_doc is not None:
                    try:
                        await hook(copy.deepcopy(previous_doc))
                    except Exception as rollback_exc:  # noqa: BLE001
                        await self._set_state(core_id, CoreState.ERROR)
                        raise ListenerCollisionError(
                            f"{message}. Rollback to the previous "
                            f"configuration also failed: {rollback_exc}"
                        ) from rollback_exc
                else:
                    logger.error(
                        "listener collision on core %s with no rollback "
                        "document available", core_id)
                raise ListenerCollisionError(message)
            self._applied_documents[core_id] = copy.deepcopy(document)

            # A corrected inbound is the recovery path for a core whose prior
            # default config failed. RUNNING must also mean the process is
            # really alive; otherwise a successful wizard response with no
            # listener is a lie. A physically single-listener service can
            # explicitly declare that deleting its final inbound means
            # stop+cleanup; never auto-restart such an empty document.
            path = driver.metadata.studio_inbounds_path
            empty_stops = bool(driver.metadata.stop_when_no_inbounds and path)
            if empty_stops:
                node: Any = document
                for segment in (item for item in str(path).split("/") if item):
                    node = node.get(segment) if isinstance(node, dict) else None
                empty_stops = not isinstance(node, list) or not node

            if empty_stops:
                actual = await driver.status()
                if actual.state is CoreState.RUNNING:
                    await driver.stop()
                if state_before in (CoreState.RUNNING, CoreState.ERROR):
                    await self._set_state(core_id, CoreState.STOPPED)
            elif state_before in (CoreState.RUNNING, CoreState.ERROR):
                actual = await driver.status()
                if actual.state is CoreState.RUNNING:
                    # A system-owned daemon (notably SoftEther) can recover
                    # while the manager record is still ERROR. Persist probe
                    # truth now instead of waiting for the health-monitor tick.
                    if state_before is not CoreState.RUNNING:
                        await self._set_state(core_id, CoreState.RUNNING)
                else:
                    await self._set_state(core_id, CoreState.STARTING)
                    try:
                        await driver.start()
                    except Exception:
                        await self._set_state(core_id, CoreState.ERROR)
                        raise
                    await self._set_state(core_id, CoreState.RUNNING)

            await self._store.save_state(
                core_id,
                state=self._states[core_id],
                enabled=self._enabled.get(core_id, False),
                settings=driver.settings,
            )

    async def persist_settings(self, core_id: str) -> None:
        """Persist a driver's validated live settings under its lifecycle lock.

        Managed SoftEther Virtual Hub metadata is changed by a live vpncmd
        transaction rather than Config Studio.  Keeping persistence behind the
        manager prevents API code from reaching into SQL rows or racing a core
        restart.  Drivers remain responsible for never placing credentials in
        ``settings``.
        """
        async with self._locks[core_id]:
            driver = self.get(core_id)
            await self._store.save_state(
                core_id,
                state=self._states[core_id],
                enabled=self._enabled.get(core_id, False),
                settings=driver.settings,
            )

    async def create_softether_policy_hub(self, **kwargs) -> dict[str, Any]:
        """Create + persist an isolated SoftEther hub as one manager operation."""
        core_id = "softether"
        async with self._locks[core_id]:
            driver = self.get(core_id)
            create = getattr(driver, "create_policy_hub", None)
            delete = getattr(driver, "delete_policy_hub", None)
            if not callable(create) or not callable(delete):
                raise CapabilityNotSupportedError(core_id, "managed_policy_hubs")
            created = await asyncio.to_thread(create, **kwargs)
            try:
                await self._store.save_state(
                    core_id, state=self._states[core_id],
                    enabled=self._enabled.get(core_id, False),
                    settings=driver.settings,
                )
            except Exception:
                # No unpersisted live hub may survive a database failure.
                try:
                    await asyncio.to_thread(delete, str(created["hub"]))
                except Exception:  # noqa: BLE001 - preserve persistence error
                    logger.exception(
                        "failed to roll back unpersisted SoftEther policy hub %s",
                        created.get("hub"))
                raise
            return created

    async def delete_softether_policy_hub(self, hub: str) -> None:
        """Delete a Zagros-owned hub and persist the reduced metadata set."""
        core_id = "softether"
        async with self._locks[core_id]:
            driver = self.get(core_id)
            delete = getattr(driver, "delete_policy_hub", None)
            if not callable(delete):
                raise CapabilityNotSupportedError(core_id, "managed_policy_hubs")
            await asyncio.to_thread(delete, hub)
            # Remote deletion is authoritative. Retry of this same admin call is
            # idempotent at vpncmd level, while stale DB metadata would recreate
            # a false inbound after reboot, so persistence failure is surfaced.
            await self._store.save_state(
                core_id, state=self._states[core_id],
                enabled=self._enabled.get(core_id, False),
                settings=driver.settings,
            )

    async def _reconcile_builtin_state(
            self, core_id: str, driver: BaseCoreDriver) -> None:
        """Built-in cores (xray) are owned by the legacy lifespan, so the
        manager's recorded state drifts from the real process (boot
        records INSTALLED while the engine is already running). The
        dashboard restart button then 400s with "'xray' is 'stopped'"
        while the core list shows running. Probe truth before lifecycle
        state checks for built-ins only."""
        if core_id not in self._builtin_core_ids:
            return
        try:
            actual = await driver.status()
        except Exception:  # noqa: BLE001 — probe failure keeps recorded state
            return
        recorded = self._states.get(core_id)
        if actual.state is CoreState.RUNNING and recorded is not CoreState.RUNNING:
            await self._set_state(core_id, CoreState.RUNNING)
        elif (actual.state is CoreState.STOPPED
              and recorded is CoreState.RUNNING):
            await self._set_state(core_id, CoreState.STOPPED)

    async def start_core(self, core_id: str) -> CoreStatus:
        async with self._locks[core_id]:
            driver = self.get(core_id)
            await self._reconcile_builtin_state(core_id, driver)
            if not self._enabled[core_id]:
                raise CoreStateError(f"Core '{core_id}' is disabled; enable it first.")
            state = self._states[core_id]
            if state == CoreState.RUNNING:
                raise CoreStateError(f"Core '{core_id}' is already running.")
            if state not in (CoreState.INSTALLED, CoreState.STOPPED, CoreState.ERROR):
                raise CoreStateError(
                    f"Cannot start core '{core_id}' from state '{state.value}'."
                )
            # §3 M5 (C-5): a stopped core whose configured listeners
            # collide with a RUNNING core must fail here, naming both
            # owners — not as a dead socket after a 'successful' start.
            own_claims = await self._listener_claims(core_id)
            running_others = await self._other_claims(core_id,
                                                      running_only=True)
            start_collisions = self._find_collisions(own_claims,
                                                     running_others)
            if start_collisions:
                raise CoreStateError(self._collision_message(start_collisions))
            await self._transition(core_id, driver, CoreState.STARTING, CoreState.RUNNING, driver.start)
            # Start-time recovery may intentionally repair persistent settings
            # (for example provisioning SoftEther authority or resolving a
            # self-installed binary). Persist the resulting validated driver
            # state instead of keeping the pre-start snapshot forever.
            await self._store.save_state(
                core_id, state=self._states[core_id],
                enabled=self._enabled.get(core_id, False),
                settings=driver.settings,
            )
            return await driver.status()

    async def stop_core(self, core_id: str) -> CoreStatus:
        async with self._locks[core_id], self._gate(core_id):
            driver = self.get(core_id)
            await self._reconcile_builtin_state(core_id, driver)
            state = self._states[core_id]
            if state not in (CoreState.RUNNING, CoreState.ERROR, CoreState.STARTING):
                raise CoreStateError(
                    f"Cannot stop core '{core_id}' from state '{state.value}'."
                )
            await self._transition(core_id, driver, CoreState.STOPPING, CoreState.STOPPED, driver.stop)
            return await driver.status()

    async def restart_core(self, core_id: str) -> CoreStatus:
        async with self._locks[core_id], self._gate(core_id):
            driver = self.get(core_id)
            await self._reconcile_builtin_state(core_id, driver)
            state = self._states[core_id]
            if state != CoreState.RUNNING:
                raise CoreStateError(f"Only a running core can be restarted ('{core_id}' is '{state.value}').")
            await self._set_state(core_id, CoreState.STOPPING)
            await driver.stop()
            await self._set_state(core_id, CoreState.STARTING)
            try:
                await driver.start()
            except Exception:
                await self._set_state(core_id, CoreState.ERROR)
                raise
            await self._set_state(core_id, CoreState.RUNNING)
            await self._store.save_state(
                core_id, state=self._states[core_id],
                enabled=self._enabled.get(core_id, False),
                settings=driver.settings,
            )
            return await driver.status()

    async def start_enabled(self) -> None:
        """Boot policy: start every enabled, previously-running core."""
        for core_id in self.list_cores():
            # Built-ins (currently Xray) are owned by the legacy application
            # lifespan.  A persisted built-in row may be rehydrated before that
            # process is attached; starting it here races/double-starts the same
            # engine and produces a false boot traceback even though it is live.
            if core_id in self._builtin_core_ids:
                continue
            if not self._enabled[core_id]:
                continue
            if self._states[core_id] not in (CoreState.INSTALLED, CoreState.STOPPED, CoreState.ERROR):
                continue
            try:
                await self.start_core(core_id)
            except Exception:
                logger.exception("Auto-start failed for core '%s'.", core_id)

    async def stop_all(self) -> None:
        self.stop_status_refresher()
        for core_id in self.list_cores():
            if self._states.get(core_id) == CoreState.RUNNING:
                try:
                    await self.stop_core(core_id)
                except Exception:
                    logger.exception("Graceful stop failed for core '%s'.", core_id)

    async def _transition(
        self,
        core_id: str,
        driver: BaseCoreDriver,
        intermediate: CoreState,
        success: CoreState,
        action: Callable[[], Awaitable[None]],
    ) -> None:
        await self._set_state(core_id, intermediate)
        try:
            await action()
        except Exception:
            await self._set_state(core_id, CoreState.ERROR)
            raise
        await self._set_state(core_id, success)

    async def _set_state(self, core_id: str, state: CoreState) -> None:
        self._states[core_id] = state
        self.invalidate_status(core_id)
        await self._store.save_state(
            core_id, state=state, enabled=self._enabled.get(core_id, False)
        )
        await self._bus.emit(
            Event.CORE_STATE_CHANGED, {"core_id": core_id, "state": state.value}
        )

    # ------------------------------------------------------------------ #
    # status & health
    # ------------------------------------------------------------------ #
    #: Serve a cached probe without re-probing for this long.
    STATUS_FRESH_SECONDS = 5.0
    #: Beyond fresh, serve stale + refresh in background up to this age;
    #: older (or no entry) awaits the singleflight probe.
    STATUS_STALE_SECONDS = 60.0

    def invalidate_status(self, core_id: str | None = None) -> None:
        if core_id is None:
            self._status_cache.clear()
        else:
            self._status_cache.pop(core_id, None)

    async def _probe_status(self, core_id: str) -> CoreStatus:
        driver = self.get(core_id)
        try:
            status = await driver.status()
        except Exception as exc:
            status = CoreStatus(
                core_id=core_id,
                state=self._states.get(core_id, CoreState.ERROR),
                health=HealthStatus.UNHEALTHY,
                version_reason=f"status probe failed: {type(exc).__name__}",
                message=str(exc),
            )
        status.enabled = self._enabled.get(core_id, False)
        import time as _time

        self._status_cache[core_id] = (_time.monotonic(), status)
        return status

    def _refresh_status(self, core_id: str) -> asyncio.Task:
        task = self._status_inflight.get(core_id)
        if task is None or task.done():
            task = asyncio.ensure_future(self._probe_status(core_id))
            self._status_inflight[core_id] = task

            def _done(_t, cid=core_id):
                self._status_inflight.pop(cid, None)

            task.add_done_callback(_done)
        return task

    async def status(self, core_id: str, *, fresh: bool = False) -> CoreStatus:
        self.get(core_id)  # unknown core raises exactly as before
        if not fresh:
            import time as _time

            cached = self._status_cache.get(core_id)
            if cached is not None:
                age = _time.monotonic() - cached[0]
                if age < self.STATUS_FRESH_SECONDS:
                    return copy.deepcopy(cached[1])
                if age < self.STATUS_STALE_SECONDS:
                    self._refresh_status(core_id)
                    return copy.deepcopy(cached[1])
        return copy.deepcopy(await self._refresh_status(core_id))

    async def status_all(self) -> list[CoreStatus]:
        return list(await asyncio.gather(*(self.status(cid) for cid in self.list_cores())))

    def start_status_refresher(self, interval: float = 45.0) -> None:
        """Keep the probe cache warm so the FIRST dashboard open after
        idle is instant too (a cold SoftEther probe is ~1.2 s even
        parallelised). Cache-only: no state reconciliation, no events
        — that remains the health monitor's job. Probing every 45 s
        is far gentler than the dashboard's own 8 s polling."""
        if self._status_refresher is not None and \
                not self._status_refresher.done():
            return

        async def _loop() -> None:
            while True:
                await asyncio.sleep(interval)
                try:
                    await asyncio.gather(*(
                        self._refresh_status(cid)
                        for cid in self.list_cores()
                        if self._enabled.get(cid, False)),
                        return_exceptions=True)
                except Exception:  # noqa: BLE001 — refresher never dies
                    logger.exception("status refresher cycle failed")

        self._status_refresher = asyncio.ensure_future(_loop())

    def stop_status_refresher(self) -> None:
        if self._status_refresher is not None:
            self._status_refresher.cancel()
            self._status_refresher = None

    async def get_logs(self, core_id: str, tail: int = 200) -> list[str]:
        driver = self.get(core_id)
        return [line async for line in driver.get_logs(tail=tail)]

    async def health_monitor(self, interval: float = 30.0) -> None:
        """Poll installed cores; publish health transitions AND reconcile the
        persisted lifecycle with the live probe truth.

        Rationale (reported bug): a sing-box core whose
        start() raised AFTER the process came up was marked ERROR while the
        binary kept serving — and the UI kept showing "error", because the
        persisted state outranked the probe and the old monitor only polled
        RUNNING cores. The probe is the ground truth for liveness:

        * live RUNNING  + recorded ERROR (or INSTALLED/STOPPED) → RUNNING
          (the process is verifiably up — self-heal the record);
        * live STOPPED  + recorded RUNNING → STOPPED (the core crashed or
          was killed out-of-band — detected instead of shown green);
        * live STOPPED  + recorded ERROR stays ERROR (a failed core must
          not silently resurrect);
        * probe EXCEPTION changes health to UNHEALTHY only — a flaky probe
          must never flip lifecycle state.
        """
        last_health: dict[str, HealthStatus] = {}
        try:
            while True:
                await self._health_cycle(last_health)
                await asyncio.sleep(interval)
        except asyncio.CancelledError:
            logger.info("CoreManager health monitor stopped.")
            raise

    async def _health_cycle(self, last_health: dict[str, HealthStatus]) -> None:
        for core_id in self.list_cores():
            recorded = self._states.get(core_id)
            if recorded in (
                CoreState.UNINSTALLED, CoreState.LOADED,
                CoreState.STARTING, CoreState.STOPPING,
            ):
                continue  # transient/absent states are not probed
            previous = last_health.get(core_id, HealthStatus.UNKNOWN)
            try:
                status = await asyncio.wait_for(
                    self.get(core_id).health_check(), timeout=15
                )
                health = status.health
            except Exception as exc:
                logger.warning("Health check failed for core '%s': %s", core_id, exc)
                health = HealthStatus.UNHEALTHY
                status = None
            if status is not None:
                # Warm the status cache with the probe we already paid for.
                status.enabled = self._enabled.get(core_id, False)
                import time as _time

                self._status_cache[core_id] = (_time.monotonic(), status)
                if status.state == CoreState.RUNNING and recorded != CoreState.RUNNING:
                    logger.info(
                        "core '%s' is live (probe) while recorded '%s' — "
                        "reconciling to running", core_id, recorded,
                    )
                    await self._set_state(core_id, CoreState.RUNNING)
                elif status.state != CoreState.RUNNING and recorded == CoreState.RUNNING:
                    logger.warning(
                        "core '%s' recorded running but probe says '%s' — "
                        "marking stopped (crash or external kill detected)",
                        core_id, status.state.value,
                    )
                    await self._set_state(core_id, CoreState.STOPPED)
            if health != previous:
                last_health[core_id] = health
                await self._bus.emit(
                    Event.CORE_HEALTH_CHANGED,
                    {"core_id": core_id, "health": health.value},
                )

    def start_health_monitor(self, interval: float = 30.0) -> asyncio.Task:
        if self._monitor_task and not self._monitor_task.done():
            return self._monitor_task
        self._monitor_task = asyncio.create_task(self.health_monitor(interval))
        return self._monitor_task

    async def stop_health_monitor(self) -> None:
        if self._monitor_task and not self._monitor_task.done():
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError:
                pass

    # ------------------------------------------------------------------ #
    # user provisioning fan-out (saga-lite)
    # ------------------------------------------------------------------ #
    async def sync_accounts(self, core_id: str,
                            accounts: list[UserAccount]) -> None:
        """Serialize a full desired-account replay with core lifecycle.

        Startup/upgrade recovery uses this before listeners start whenever the
        driver supports offline reconciliation. Keeping it on CoreManager
        prevents a concurrent Studio restart or account mutation from
        publishing a half-restored config.
        """
        async with self._locks[core_id], self._gate(core_id):
            await self.get(core_id).sync_accounts(accounts)

    async def provision_user(
        self, accounts: Mapping[str, UserAccount]
    ) -> list[ProvisionResult]:
        """Create the user's accounts on every requested core.

        One core failing never blocks the others — each core reports its own
        ``ProvisionResult`` so the service layer can flag rows for reconciliation.
        """
        async def _create(core_id: str, account: UserAccount) -> ProvisionResult:
            try:
                driver = self.get(core_id)
            except CoreNotFoundError as exc:
                return ProvisionResult(core_id=core_id, account_id=account.account_id,
                                       success=False, error=str(exc))
            try:
                async with self._locks[core_id], self._gate(core_id):
                    await driver.create_account(account)
                return ProvisionResult(core_id=core_id, account_id=account.account_id, success=True)
            except Exception as exc:
                logger.error("Provisioning on core '%s' failed: %s", core_id, exc)
                return ProvisionResult(core_id=core_id, account_id=account.account_id,
                                       success=False, error=str(exc))

        return list(await asyncio.gather(*(
            _create(core_id, account) for core_id, account in accounts.items()
        )))

    async def update_user(self, accounts: Mapping[str, UserAccount]) -> list[ProvisionResult]:
        async def _update(core_id: str, account: UserAccount) -> ProvisionResult:
            try:
                async with self._locks[core_id], self._gate(core_id):
                    await self.get(core_id).update_account(account)
                return ProvisionResult(core_id=core_id, account_id=account.account_id, success=True)
            except Exception as exc:
                return ProvisionResult(core_id=core_id, account_id=account.account_id,
                                       success=False, error=str(exc))

        return list(await asyncio.gather(*(
            _update(core_id, account) for core_id, account in accounts.items()
        )))

    async def suspend_user(self, accounts: Mapping[str, UserAccount]) -> list[ProvisionResult]:
        """Suspend the user's access on every core — simultaneously.

        Strategy per core (capability-driven, never name-driven):
          * SUSPEND_RESUME → cheap native ``suspend_account``
          * else USER_MANAGEMENT → ``update_account(enabled=False)``
          * else → explicit failure result (no pretend-suspends)
        """
        async def _suspend(core_id: str, account: UserAccount) -> ProvisionResult:
            try:
                driver = self.get(core_id)
                async with self._locks[core_id], self._gate(core_id):
                    if driver.supports(Capability.SUSPEND_RESUME):
                        await driver.suspend_account(account.account_id)
                    elif driver.supports(Capability.USER_MANAGEMENT):
                        await driver.update_account(account.model_copy(update={"enabled": False}))
                    else:
                        raise CapabilityNotSupportedError(core_id, Capability.SUSPEND_RESUME.value)
                return ProvisionResult(core_id=core_id, account_id=account.account_id, success=True)
            except Exception as exc:
                logger.error("Suspend on core '%s' failed: %s", core_id, exc)
                return ProvisionResult(core_id=core_id, account_id=account.account_id,
                                       success=False, error=str(exc))

        return list(await asyncio.gather(*(
            _suspend(core_id, account) for core_id, account in accounts.items()
        )))

    async def resume_user(self, accounts: Mapping[str, UserAccount]) -> list[ProvisionResult]:
        """Resume the user's access on every core — simultaneously."""
        async def _resume(core_id: str, account: UserAccount) -> ProvisionResult:
            try:
                driver = self.get(core_id)
                async with self._locks[core_id], self._gate(core_id):
                    if driver.supports(Capability.SUSPEND_RESUME):
                        await driver.resume_account(account)
                    elif driver.supports(Capability.USER_MANAGEMENT):
                        await driver.update_account(account.model_copy(update={"enabled": True}))
                    else:
                        raise CapabilityNotSupportedError(core_id, Capability.SUSPEND_RESUME.value)
                return ProvisionResult(core_id=core_id, account_id=account.account_id, success=True)
            except Exception as exc:
                logger.error("Resume on core '%s' failed: %s", core_id, exc)
                return ProvisionResult(core_id=core_id, account_id=account.account_id,
                                       success=False, error=str(exc))

        return list(await asyncio.gather(*(
            _resume(core_id, account) for core_id, account in accounts.items()
        )))

    async def deprovision_user(self, accounts: Mapping[str, str]) -> list[ProvisionResult]:
        """Remove a user's accounts: ``{core_id: account_id}``."""
        async def _delete(core_id: str, account_id: str) -> ProvisionResult:
            try:
                async with self._locks[core_id], self._gate(core_id):
                    await self.get(core_id).delete_account(account_id)
                return ProvisionResult(core_id=core_id, account_id=account_id, success=True)
            except Exception as exc:
                return ProvisionResult(core_id=core_id, account_id=account_id,
                                       success=False, error=str(exc))

        return list(await asyncio.gather(*(
            _delete(core_id, account_id) for core_id, account_id in accounts.items()
        )))

    # ------------------------------------------------------------------ #
    # statistics aggregation (capability-gated, error-isolated)
    # ------------------------------------------------------------------ #
    async def aggregate_usage(
        self, accounts: Mapping[str, list[str]]
    ) -> list[UsageRecord]:
        """Collect usage records for the given accounts per core."""
        async def _collect(core_id: str, account_ids: list[str]) -> list[UsageRecord]:
            try:
                driver = self.get(core_id)
                if not driver.supports(Capability.USAGE_ACCOUNTING):
                    return []
                return await driver.get_usage(account_ids=account_ids)
            except Exception:
                logger.exception("Usage collection failed for core '%s'.", core_id)
                return []

        groups = await asyncio.gather(*(
            _collect(core_id, ids) for core_id, ids in accounts.items()
        ))
        return [record for group in groups for record in group]

    async def online_devices(
        self, accounts: Mapping[str, list[str]]
    ) -> list[DeviceSession]:
        async def _collect(core_id: str, account_ids: list[str]) -> list[DeviceSession]:
            try:
                driver = self.get(core_id)
                if not driver.supports(Capability.ONLINE_TRACKING):
                    return []
                return await driver.get_online_devices(account_ids=account_ids)
            except Exception:
                logger.exception("Online-device collection failed for core '%s'.", core_id)
                return []

        groups = await asyncio.gather(*(
            _collect(core_id, ids) for core_id, ids in accounts.items()
        ))
        return [session for group in groups for session in group]
