"""Cross-core usage recorder — the shared-quota pipeline ("P4 recorder").

ONE counter set rules them all: every configured core reports per-account
deltas (drivers convert raw/persistent counters into non-negative deltas via
their in-process trackers), and this module folds each delta into:

* the **legacy master counter** (``users.used_traffic``) — the number every
  review/quota/admin-cap flow already enforces on, so a user over limit via
  Hysteria2 + WireGuard + PPTP traffic suspends exactly like xray traffic;
* the **platform quota store** — the portal reads this view;
* the **usage journal** (analytics, per-core totals);
* the **persistent baseline store** — handed back to driver trackers at boot
  so a panel restart never re-reports a whole counter (exactly-once).

Driver contracts stay untouched (business logic lives here, not in drivers):
a core missing USAGE_ACCOUNTING is skipped quietly; a core that errors on a
single tick is logged and skipped — one bad core never blocks the others.
"""
from __future__ import annotations

from app.platform.account_ownership import account_owners as all_account_owners
from app.utils import job_loop

import asyncio
import contextvars
import logging
import threading
from contextlib import asynccontextmanager, contextmanager

from sqlalchemy import update

logger = logging.getLogger(__name__)
_pass_lock = threading.Lock()

# --------------------------------------------------------------------- #
# Flush-and-hold gate (tail-usage loss on core restart).
#
# Usage is collected on a 60 s sweep, but many cores keep their counters
# only in the daemon's memory: restarting/stopping/reconfiguring a core
# (or deleting an account from it) before the next sweep destroyed the
# uncollected tail permanently. Every destructive core operation now
# runs inside :func:`destructive_core_op` (async) or its sync twin:
# acquire the recorder pass lock, flush the affected core's counters,
# and HOLD the lock across the operation so no sweep can interleave a
# read against a half-stopped core.
#
# The gate is DISABLED by default and enabled only by the live panel
# after boot hydration + baseline restore (app/__init__ boot sequence).
# That ordering is load-bearing: during boot, studio/account replay
# runs against daemons that may have survived the panel restart while
# driver trackers have not yet received their persisted baselines — a
# flush there would emit whole cumulative counters (double-count).
# hostctl (a separate process that never enables the gate) is covered
# by the same default.
# --------------------------------------------------------------------- #
_flush_gate_enabled = False
# Reentrancy depth, propagated by asyncio tasks and asyncio.to_thread:
# a destructive op nested inside another (manager gate -> legacy xray
# stop, apply -> account suspend) must neither re-acquire the pass
# lock (deadlock) nor flush again (the outer gate already did).
_gate_depth: contextvars.ContextVar[int] = contextvars.ContextVar(
    "usage_flush_gate_depth", default=0)
# Thread that currently owns _pass_lock (best-effort, for the sync
# gate's same-thread reentry guard; the depth var is the primary one).
_pass_owner: int | None = None


def set_flush_gate_enabled(enabled: bool) -> None:
    """Enable/disable the destructive-op flush gate (see block above)."""
    global _flush_gate_enabled
    _flush_gate_enabled = bool(enabled)
    logger.info("usage flush gate %s",
                "enabled" if _flush_gate_enabled else "disabled")


def flush_gate_enabled() -> bool:
    return _flush_gate_enabled


def flush_gate_depth() -> int:
    return _gate_depth.get()


def _note_pass_owner() -> None:
    global _pass_owner
    _pass_owner = threading.get_ident()


def _clear_pass_owner() -> None:
    global _pass_owner
    _pass_owner = None


def _baseline_key(core_id: str, account_id: str) -> str:
    return f"{core_id}:{account_id}"


_XRAY_PROTOCOL_SUFFIXES = frozenset(
    {"vmess", "vless", "trojan", "shadowsocks", "naive", "masque", "hysteria"})


def _provider_owner_aliases(
    owners: dict[tuple[str, str], int],
) -> dict[tuple[str, str], int]:
    """Add provider-native identities to the platform attribution map.

    Legacy Xray emits one stats identity ``<legacy-id>.<username>`` shared by
    every Xray protocol, while delivery rows are
    ``<legacy-id>.<username>.<protocol>``.  Requiring an exact row match made
    every Xray UsageRecord ownerless.  Alias only known protocol suffixes and
    only when every matching row belongs to the same user, so malformed or
    cross-user identities fail closed rather than leaking usage.
    """
    expanded = dict(owners)
    candidates: dict[tuple[str, str], set[int]] = {}
    for (core_id, account_id), user_id in owners.items():
        if core_id != "xray":
            continue
        prefix, dot, protocol = account_id.rpartition(".")
        if dot and prefix and protocol in _XRAY_PROTOCOL_SUFFIXES:
            candidates.setdefault((core_id, prefix), set()).add(user_id)
    for key, user_ids in candidates.items():
        if len(user_ids) == 1:
            expanded[key] = next(iter(user_ids))
    return expanded


def _account_ids_for_core(
    owners: dict[tuple[str, str], int], core_id: str,
) -> list[str]:
    return sorted({account_id for cid, account_id in owners if cid == core_id})


def _inbound_usage_ids(runtime) -> dict[str, list[str]]:
    """Per-core inbound-level (ownerless) usage account ids, by driver hook.

    GRE-style site-to-site cores account per inbound, not per user, so
    their ids never appear in the ownership map — without this their
    persisted baselines would never be handed back at boot and a restart
    would re-emit the whole cumulative counter.
    """
    out: dict[str, list[str]] = {}
    manager = getattr(runtime, "core_manager", None)
    if manager is None:
        return out
    try:
        core_ids = manager.list_cores()
    except Exception:  # noqa: BLE001 — restore must never block boot
        return out
    for core_id in core_ids:
        try:
            driver = manager.get(core_id)
            ids = driver.inbound_usage_account_ids()
        except Exception:  # noqa: BLE001 — a broken core keeps no restore
            continue
        if ids:
            out[core_id] = [str(i) for i in ids]
    return out


async def restore_baselines(runtime) -> None:
    """Boot-time: hand persisted cumulative baselines back to driver trackers."""
    owners = _provider_owner_aliases(
        await asyncio.to_thread(all_account_owners, runtime)
    )
    by_core: dict[str, dict[str, tuple[int, int]]] = {}
    for (core_id, account_id) in owners:
        by_core.setdefault(core_id, {})[account_id] = (0, 0)
    for core_id, account_ids in _inbound_usage_ids(runtime).items():
        for account_id in account_ids:
            by_core.setdefault(core_id, {})[account_id] = (0, 0)
    for core_id, accounts in by_core.items():
        keys = [_baseline_key(core_id, a) for a in accounts]
        try:
            prefix_reader = getattr(runtime.baselines, "get_prefix", None)
            if callable(prefix_reader):
                all_core = await prefix_reader(f"{core_id}:")
                stored = {
                    key: totals for key, totals in all_core.items()
                    if any(
                        key == _baseline_key(core_id, account_id)
                        or key.startswith(
                            _baseline_key(core_id, account_id) + "::"
                        )
                        for account_id in accounts
                    )
                }
            else:
                stored = await runtime.baselines.get_many(keys)
        except Exception as exc:  # noqa: BLE001 — never block boot on baselines
            logger.warning("baseline restore read failed for core %s: %s", core_id, exc)
            continue
        # These managed local providers are torn down and recreated during a
        # graceful panel/container replacement, so their cumulative counters
        # begin a new generation at zero. Restoring the old cursor can lose an
        # entire first transfer when it happens to reach the same value. Xray
        # native-node sub-cursors are external and remain restoreable.
        if core_id in {"xray", "sing-box", "wireguard"}:
            stored = ({key: value for key, value in stored.items()
                       if core_id == "xray" and "::node::" in key})
        if not stored:
            continue
        ready = {key.split(":", 1)[1]: totals for key, totals in stored.items()}
        try:
            runtime.core_manager.get(core_id).restore_usage_baselines(ready)
        except Exception as exc:  # noqa: BLE001
            logger.warning("baseline restore failed for core %s: %s", core_id, exc)


# --------------------------------------------------------------------- #
# Bug hunt §2 H2: node deltas are consumed destructively at collect time
# (the agent's cursor advances on read), so an un-folded delta must never
# exist only in this process's memory. Collected deltas land in a durable
# panel-side buffer FIRST and are acknowledged (removed) only after their
# fold succeeds; a failed tick leaves them buffered for the next one.
# --------------------------------------------------------------------- #
_PENDING_NODE_KEY = "usage_recorder.pending_node_deltas.v1"
_pending_node_fallback: dict[int, list[dict]] = {}


def _node_record_to_dict(r) -> dict:
    return {"core_id": r.core_id, "account_id": r.account_id,
            "node_id": r.node_id, "uplink_bytes": int(r.uplink_bytes),
            "downlink_bytes": int(r.downlink_bytes)}


def _node_record_from_dict(d: dict):
    from app.cores.types import UsageRecord

    return UsageRecord(
        core_id=str(d.get("core_id") or ""), account_id=str(d.get("account_id") or ""),
        node_id=d.get("node_id"),
        uplink_bytes=int(d.get("uplink_bytes") or 0),
        downlink_bytes=int(d.get("downlink_bytes") or 0))


async def _load_pending_node_deltas(runtime) -> list:
    kv = getattr(runtime, "kv", None)
    if kv is not None:
        try:
            raw = await kv.get_value(_PENDING_NODE_KEY)
        except Exception as exc:  # noqa: BLE001 — buffer read must not kill the tick
            logger.warning("pending node-delta buffer read failed: %s", exc)
            raw = None
        return [_node_record_from_dict(d) for d in (raw or [])
                if isinstance(d, dict)]
    return [_node_record_from_dict(d)
            for d in _pending_node_fallback.get(id(runtime), [])]


async def _save_pending_node_deltas(runtime, records) -> None:
    payload = [_node_record_to_dict(r) for r in records]
    kv = getattr(runtime, "kv", None)
    if kv is not None:
        try:
            await kv.set_value(_PENDING_NODE_KEY, payload)
            return
        except Exception as exc:  # noqa: BLE001 — degrade to memory, loudly
            logger.warning("pending node-delta buffer save failed: %s", exc)
    _pending_node_fallback[id(runtime)] = payload


async def _fold_user_records(runtime, owners, user_id: int, records,
                             up: int, down: int) -> bool:
    """One user's fold unit (bug hunt §2 H1): quota first, journal second.

    All-or-nothing per user: a quota failure applies nothing; a journal
    failure compensates the quota add with its exact inverse, so the unit
    can be retried next tick without losing or double-counting a byte.
    """
    try:
        await runtime.quota.add(user_id, up, down)
    except Exception as exc:  # noqa: BLE001 — isolated per user by design
        logger.warning(
            "usage fold quota add failed for user %s (retried next tick): %s",
            user_id, exc)
        return False
    try:
        await runtime.usage_journal.append(records, owners)
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "usage fold journal append failed for user %s "
            "(compensating quota): %s", user_id, exc)
        try:
            await runtime.quota.add(user_id, -up, -down)
        except Exception as comp_exc:  # noqa: BLE001
            logger.error(
                "usage fold compensation failed for user %s: %s",
                user_id, comp_exc)
        return False
    return True


async def _tags_for(runtime, cache: dict, core_id: str, account_id: str,
                    owner: int) -> list[str]:
    """Inbound tags of one account (cached per recorder tick)."""
    key = (core_id, str(account_id))
    if key in cache:
        return cache[key]
    tags: list[str] = []
    try:
        for acc in await asyncio.to_thread(runtime.users.accounts_of, owner):
            if acc["core_id"] == core_id and                     str(acc["account_id"]) == str(account_id):
                tags = list((acc.get("settings") or {}).get("inbound_tags") or [])
                break
    except Exception:  # noqa: BLE001 — coefficients degrade to 1.0
        tags = []
    cache[key] = tags
    return tags


async def record_once(runtime, core_ids=None, include_nodes: bool = True) -> int:
    """One recorder pass; returns applied delta rows.

    ``core_ids`` scopes the pass to those local cores (the flush gate
    only needs the core about to be destroyed); ``include_nodes=False``
    skips node collection entirely — a local core restart cannot lose
    node counters, and collecting them would add a network round-trip
    (and destructive agent-cursor reads) to every local operation.
    Defaults reproduce the full sweep exactly.
    """
    # Mark the pass in the context: a destructive op triggered from
    # inside a pass (driver hook restarting its own core) must not try
    # to re-acquire the pass lock the sweep already holds.
    token = _gate_depth.set(_gate_depth.get() + 1)
    try:
        return await _record_once_pass(
            runtime, core_ids=core_ids, include_nodes=include_nodes)
    finally:
        _gate_depth.reset(token)


async def _record_once_pass(runtime, core_ids=None,
                            include_nodes: bool = True) -> int:
    """One recorder pass across all enabled cores; returns applied delta rows.

    This is the sole per-user counter consumer, including built-in Xray. The
    former legacy Xray scheduler called the same provider with ``reset=True``
    while this recorder sampled cumulative counters, leaving the platform
    quota/journal empty and making ownership impossible to prove. One reader
    and one fold path removes that split-brain/double-count race.

    Fold contract (bug hunt §2 H1/H2): the fold is atomic PER USER — quota
    add + journal append land together or not at all (a journal failure
    compensates the quota add). A core's tracker baseline is persisted
    only for accounts whose fold landed; failed accounts rewind in memory
    and keep their last persisted baseline, so their bytes re-emit next
    tick instead of being lost in-process or double-counted on restart.
    Node deltas sit in a durable buffer and are acknowledged only after
    their fold succeeds.
    """
    from app.cores.types import Capability

    manager = runtime.core_manager
    owners = _provider_owner_aliases(
        await asyncio.to_thread(all_account_owners, runtime)
    )
    applied: list = []
    per_user: dict[int, list[int]] = {}
    # f-usagecoeff-1: coefficient sources load ONCE per tick; the account →
    # inbound-tags map resolves per-inbound pricing (service cores are 1:1).
    from app.platform.usage_coeffs import load as _load_coeffs
    coeffs = _load_coeffs(runtime)
    acc_tags: dict[tuple[str, str], list[str]] = {}
    # f-usagecoeff-1: QUOTA side vs BILLING side (admin users_usage) may
    # carry different factors — accumulated separately, journal stays raw.
    per_user_billing: dict[int, int] = {}

    wanted = None if core_ids is None else {str(c) for c in core_ids}
    for core_id in manager.list_cores():
        if wanted is not None and core_id not in wanted:
            continue
        # A scoped flush names its core explicitly because that core is
        # about to be destroyed — bill its tail even if it is disabled
        # (a surviving daemon does not care about the enabled flag).
        if wanted is None and not manager.is_enabled(core_id):
            continue
        try:
            driver = manager.get(core_id)
        except Exception:  # noqa: BLE001 — not loaded right now: skip honestly
            continue
        if Capability.USAGE_ACCOUNTING not in driver.metadata.capabilities:
            continue
        account_ids = _account_ids_for_core(owners, core_id)
        # Inbound-level (ownerless) usage: ids the driver declares via
        # inbound_usage_account_ids() (GRE's "gre:<tag>"). They are read
        # and folded in the SAME pass as user accounts — one read, one
        # baseline contract — but land in the journal with user_id NULL
        # instead of a user's quota. An id that somehow also has an
        # owner stays a user account (owned wins).
        try:
            inbound_ids = [str(i) for i in
                           (driver.inbound_usage_account_ids() or [])
                           if (core_id, str(i)) not in owners]
        except Exception:  # noqa: BLE001 — hook failure = no inbound ids
            inbound_ids = []
        if not account_ids and not inbound_ids:
            continue
        read_ids = account_ids + [i for i in inbound_ids
                                  if i not in account_ids]
        inbound_set = set(inbound_ids)
        # Bug hunt §2 H1: driver trackers advance their in-memory baseline
        # at READ time, so capture the pre-read cursors first — a fold that
        # fails must be able to rewind them, or the already-read bytes are
        # lost for the process lifetime (and double-counted after a
        # restart, when the stale persisted baseline is restored).
        try:
            pre_snapshot = driver.usage_tracker_snapshot(read_ids)
        except Exception:  # noqa: BLE001
            pre_snapshot = {}
        try:
            records = await driver.get_usage(account_ids=read_ids)
        except Exception as exc:  # noqa: BLE001 — isolate a broken tick
            logger.warning("usage read failed for core %s (tick skipped): %s", core_id, exc)
            continue
        records = [r for r in (records or []) if r.uplink_bytes or r.downlink_bytes]

        # Capture the cursor after the read, but persist it per account
        # only once that account's deltas have actually folded (below).
        # Persisting the baseline first created a crash window that
        # permanently lost bytes; persisting it for a FAILED fold created
        # the restart double-count.
        try:
            snapshot = driver.usage_tracker_snapshot(read_ids)
        except Exception:  # noqa: BLE001
            snapshot = {}

        # Group this core's deltas per owner for the per-user fold units.
        # Inbound-level records split off first: no owner exists for them
        # BY DESIGN (site-to-site), so the ownerless-drop rule below must
        # not see them.
        core_groups: dict[int, dict] = {}
        inbound_records: list = []
        for r in records:
            if r.account_id in inbound_set:
                inbound_records.append(r)
                continue
            owner = owners.get((r.core_id, r.account_id))
            if owner is None:
                continue  # account revoked after the read — honest drop
            tags = await _tags_for(runtime, acc_tags, r.core_id, r.account_id, owner)
            qf, bf = coeffs.factors_for_tags(tags)
            # f-usagecoeff-2: audit trail — the row keeps the factors its
            # bytes were multiplied by for quota/billing (journal stays raw)
            r.quota_factor, r.billing_factor = round(qf, 6), round(bf, 6)
            group = core_groups.setdefault(
                owner, {"records": [], "up": 0, "down": 0, "billing": 0})
            group["records"].append(r)
            group["up"] += int(r.uplink_bytes * qf)
            group["down"] += int(r.downlink_bytes * qf)
            group["billing"] += int((r.uplink_bytes + r.downlink_bytes) * bf)

        failed_accounts: set[str] = set()
        for user_id, group in core_groups.items():
            if await _fold_user_records(runtime, owners, user_id,
                                        group["records"], group["up"],
                                        group["down"]):
                totals = per_user.setdefault(user_id, [0, 0])
                totals[0] += group["up"]
                totals[1] += group["down"]
                per_user_billing[user_id] = (
                    per_user_billing.get(user_id, 0) + group["billing"])
                applied.extend(group["records"])
            else:
                failed_accounts.update(
                    str(r.account_id) for r in group["records"])

        # Inbound-level fold unit: the journal append IS the fold — it
        # writes the rows with user_id NULL and rolls them into the
        # system / core:<id> / node aggregates in the same transaction,
        # which is exactly what backs the Cores totals and the inbound
        # row's traffic figure. No quota, no coefficients: there is no
        # user to bill. All-or-nothing per core like the per-user units:
        # a failed append rewinds every inbound cursor of this core
        # below, so the bytes re-emit next tick instead of being lost.
        inbound_failed = False
        if inbound_records:
            try:
                await runtime.usage_journal.append(inbound_records, owners)
                applied.extend(inbound_records)
            except Exception as exc:  # noqa: BLE001 — retried next tick
                logger.warning(
                    "inbound-level usage fold failed for core %s "
                    "(retried next tick): %s", core_id, exc)
                inbound_failed = True

        # Baselines: persist the post-read cursor ONLY for accounts whose
        # fold landed (ownerless drops and zero-delta accounts count as
        # landed — there is nothing to re-emit for them). Failed accounts
        # rewind in memory and keep their last persisted cursor, so the
        # next tick — or a restart — re-emits exactly the un-folded bytes.
        persist: dict[str, tuple[int, int]] = {}
        rewind: dict[str, tuple[int, int]] = {}
        for account_id, totals_ in snapshot.items():
            key = str(account_id)
            if (key in failed_accounts or key.split("::")[0] in failed_accounts
                    or (inbound_failed and key in inbound_set)):
                rewind[key] = pre_snapshot.get(account_id, (0, 0))
            else:
                persist[_baseline_key(core_id, key)] = (
                    int(totals_[0]), int(totals_[1]))
        if rewind:
            try:
                driver.restore_usage_baselines(rewind)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "usage tracker rewind failed for core %s: %s", core_id, exc)
        if persist:
            try:
                await runtime.baselines.set_many(persist)
            except Exception as exc:  # noqa: BLE001
                # In-memory trackers are already correct; only a restart
                # before the next successful persist can replay
                # (over-count) — never skip. Same accepted trade as before.
                logger.warning(
                    "baseline persist failed for core %s: %s", core_id, exc)

    # Nodes hold their own cumulative counters, so their deltas are a
    # separate provider: folding them here is what makes a user's quota
    # follow them to whatever server they connect through. Bug hunt §2 H2:
    # collection is destructive (the agent's cursor advances on read), so
    # fresh deltas are appended to the DURABLE panel-side buffer before
    # any fold is attempted, and a record leaves the buffer only when its
    # user's fold unit succeeded — acknowledge-only-on-success. Ownerless
    # records (account revoked) are dropped on purpose, like the local
    # path. A node-side failure must never take the local cores'
    # accounting down with it.
    pending_node = (await _load_pending_node_deltas(runtime)
                    if include_nodes else [])
    try:
        if include_nodes:
            from app.nodes.service import collect_node_usage

            fresh_node = await collect_node_usage(runtime)
        else:
            fresh_node = []
    except Exception as exc:  # noqa: BLE001 — never break the local fold
        logger.warning("node usage collection failed (tick continues): %s", exc)
        fresh_node = []
    if fresh_node:
        pending_node.extend(fresh_node)
        await _save_pending_node_deltas(runtime, pending_node)
    if pending_node:
        node_groups: dict[int, dict] = {}
        for r in pending_node:
            owner = owners.get((r.core_id, r.account_id))
            if owner is None:
                continue  # account revoked — honest drop, acked below
            tags = await _tags_for(runtime, acc_tags, r.core_id, r.account_id, owner)
            # f-usagecoeff-2: NO master factor here — node deltas were
            # already scaled by the node's own usage_coefficient in
            # collect_node_usage; per-inbound and the quota/billing split
            # still apply.
            qf, bf = coeffs.factors_for_tags(tags, with_master=False)
            # f-usagecoeff-2: the recorded pair INCLUDES the node's own
            # coefficient — it is already inside these bytes
            r.quota_factor, r.billing_factor = round(qf, 6), round(bf, 6)
            group = node_groups.setdefault(
                owner, {"records": [], "up": 0, "down": 0, "billing": 0})
            group["records"].append(r)
            group["up"] += int(r.uplink_bytes * qf)
            group["down"] += int(r.downlink_bytes * qf)
            group["billing"] += int((r.uplink_bytes + r.downlink_bytes) * bf)
        remaining_node: list = []
        for user_id, group in node_groups.items():
            if await _fold_user_records(runtime, owners, user_id,
                                        group["records"], group["up"],
                                        group["down"]):
                totals = per_user.setdefault(user_id, [0, 0])
                totals[0] += group["up"]
                totals[1] += group["down"]
                per_user_billing[user_id] = (
                    per_user_billing.get(user_id, 0) + group["billing"])
                applied.extend(group["records"])
            else:
                remaining_node.extend(group["records"])
        await _save_pending_node_deltas(runtime, remaining_node)

    if not applied:
        return 0

    # Fold into the legacy master/admin counters in one transaction.  This is
    # still the quota/review API's compatibility view, but it no longer owns a
    # second provider read. ``online_at`` follows real attributed growth.
    try:
        from datetime import datetime

        from app.db import GetDB
        from app.db.models import Admin as LegacyAdmin
        from app.db.models import User as LegacyUser

        # f-usagecoeff-1: the QUOTA side and the BILLING side may carry
        # different factors (used_traffic follows the user's data limit;
        # users_usage is what a reseller is invoiced for). The per-user
        # quota factors were resolved above; recompute the billing factor
        # from the same tag map so the two can diverge safely.
        # f-usagecoeff-1: used_traffic follows the QUOTA factor (it gates
        # the user's data limit); users_usage follows the BILLING factor —
        # the number a reseller is actually invoiced for.
        with GetDB() as db:
            for user_id, (up, down) in per_user.items():
                row = await asyncio.to_thread(runtime.users.get_user, user_id)
                if row is None:
                    continue
                legacy = db.query(LegacyUser).filter(
                    LegacyUser.username == row.username
                ).one_or_none()
                if legacy is None:
                    continue
                amount = int(up) + int(down)  # quota-scaled above
                db.execute(
                    update(LegacyUser)
                    .where(LegacyUser.id == legacy.id)
                    .values(
                        used_traffic=LegacyUser.used_traffic + amount,
                        online_at=datetime.utcnow(),
                    )
                )
                if legacy.admin_id is not None:
                    billed = per_user_billing.get(user_id, amount)
                    db.execute(
                        update(LegacyAdmin)
                        .where(LegacyAdmin.id == legacy.admin_id)
                        .values(users_usage=LegacyAdmin.users_usage + billed)
                    )
            db.commit()
    except Exception as exc:  # noqa: BLE001 — legacy side is optional in tests
        logger.warning("legacy counter fold failed (platform quota still applied): %s", exc)

    # Rebecca Services accrual (§1.5, R-DP4): rides INSIDE this fold —
    # per_user_billing holds exactly the users whose fold unit succeeded,
    # so service/link counters can never include un-folded bytes. The
    # pairs that accrued get their §1.4 reconcile (trigger (a)).
    try:
        from app.platform import services as _services

        accrued = await asyncio.to_thread(
            _services.accrue_fold_deltas, runtime, dict(per_user_billing))
        for admin_id, service_id in accrued:
            await _services.reconcile_service_link(runtime, admin_id, service_id)
    except Exception as exc:  # noqa: BLE001 — accrual never breaks the fold
        logger.warning("service usage accrual failed (fold still applied): %s", exc)

    # (Baselines were persisted per core above, only for accounts whose
    # fold landed; node deltas were acknowledged out of the durable
    # buffer only on fold success.)

    logger.info("core usage recorder applied %d deltas across %d users",
                len(applied), len(per_user))
    return len(applied)


def record_core_usages() -> None:
    """Scheduler entry point (sync) — safe no-op without a platform runtime.

    Non-blocking acquire: while a destructive-op gate holds the pass
    lock, the sweep simply skips this tick — the gate already flushed
    the affected core, and the next tick collects the rest.
    """
    if not _pass_lock.acquire(blocking=False):
        return
    _note_pass_owner()
    try:
        try:
            import app as _app

            runtime = getattr(_app.app.state, "zagros", None)
        except Exception:  # noqa: BLE001 — jobs must never crash the scheduler
            runtime = None
        if runtime is None:
            return
        try:
            job_loop.run(record_once(runtime))
        except Exception as exc:  # noqa: BLE001
            logger.warning("core usage recorder tick failed: %s", exc)
    finally:
        _clear_pass_owner()
        _pass_lock.release()


async def flush_before_shutdown(runtime) -> int:
    """Serialize one final provider read before managed cores are stopped."""
    await asyncio.to_thread(_pass_lock.acquire)
    _note_pass_owner()
    try:
        return await record_once(runtime)
    finally:
        _clear_pass_owner()
        _pass_lock.release()


async def record_once_locked(runtime) -> int:
    """``record_once`` under the recorder's pass lock (§2 L1).

    record_core_usages (the 30 s scheduler tick) and
    flush_before_shutdown both serialize on _pass_lock, but the
    connection-lease sweep called record_once directly — two passes
    on different loops could interleave driver get_usage reads and
    baseline writes, persisting a newer cursor before an older fold
    committed (double-count / lost delta). Every caller now takes
    the same lock.
    """
    await asyncio.to_thread(_pass_lock.acquire)
    _note_pass_owner()
    try:
        return await record_once(runtime)
    finally:
        _clear_pass_owner()
        _pass_lock.release()


# --------------------------------------------------------------------- #
# Flush-and-hold gate (see the state block at the top of this module)
# --------------------------------------------------------------------- #
@asynccontextmanager
async def destructive_core_op(runtime, core_id: str | None = None):
    """Flush ``core_id``'s usage tail, then hold the pass lock across
    the destructive operation in the ``async with`` body.

    ``core_id=None`` flushes every local core plus nodes. A disabled
    gate (boot hydration, hostctl, shutdown teardown) and a nested
    gate (depth > 0 — the outer gate already flushed and holds the
    lock) are transparent pass-throughs. Flush failure is best-effort,
    mirroring the shutdown precedent: log loudly and still proceed —
    a wedged recorder must never block core lifecycle forever, and
    the alternative (refusing the restart) loses the same tail when
    the operator forces it another way.
    """
    if not _flush_gate_enabled or _gate_depth.get() > 0:
        token = _gate_depth.set(_gate_depth.get() + 1)
        try:
            yield
        finally:
            _gate_depth.reset(token)
        return
    await asyncio.to_thread(_pass_lock.acquire)
    _note_pass_owner()
    token = _gate_depth.set(1)
    try:
        try:
            await record_once(
                runtime,
                core_ids={core_id} if core_id else None,
                include_nodes=core_id is None)
        except Exception:  # noqa: BLE001 — best-effort, see docstring
            logger.exception(
                "usage flush before destructive op on core %s failed — "
                "proceeding anyway; uncollected tail usage may be lost",
                core_id or "<all>")
        yield
    finally:
        _gate_depth.reset(token)
        _clear_pass_owner()
        _pass_lock.release()


@contextmanager
def destructive_core_op_sync(runtime, core_id: str | None = None):
    """Sync twin of :func:`destructive_core_op` for legacy sync callers
    (the xray process wrapper). The flush runs on the shared job loop,
    exactly like the scheduler sweep.

    Extra deadlock guards beyond the async gate, because sync callers
    can sit on threads the async gate never sees:

    * called from the job-loop thread itself — blocking it on a flush
      scheduled onto that same loop would deadlock; skip loudly;
    * called from the thread that already owns the pass lock (the
      scheduler tick thread) — re-acquiring a plain Lock self-deadlocks.
    """
    if not _flush_gate_enabled or _gate_depth.get() > 0:
        token = _gate_depth.set(_gate_depth.get() + 1)
        try:
            yield
        finally:
            _gate_depth.reset(token)
        return
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is not None and running is getattr(job_loop, "_loop", None):
        logger.error(
            "usage flush before destructive op on core %s skipped: "
            "called from the recorder job loop (would deadlock); "
            "uncollected tail usage may be lost", core_id or "<all>")
        yield
        return
    if _pass_owner == threading.get_ident():
        logger.error(
            "usage flush before destructive op on core %s skipped: "
            "pass lock already owned by this thread; "
            "uncollected tail usage may be lost", core_id or "<all>")
        yield
        return
    _pass_lock.acquire()
    _note_pass_owner()
    token = _gate_depth.set(1)
    try:
        try:
            job_loop.run(record_once(
                runtime,
                core_ids={core_id} if core_id else None,
                include_nodes=core_id is None))
        except Exception:  # noqa: BLE001 — best-effort, see async gate
            logger.exception(
                "usage flush before destructive op on core %s failed — "
                "proceeding anyway; uncollected tail usage may be lost",
                core_id or "<all>")
        yield
    finally:
        _gate_depth.reset(token)
        _clear_pass_owner()
        _pass_lock.release()
