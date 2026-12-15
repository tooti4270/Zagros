"""Parsers for the real counter sources of the IPsec family.

* IKEv2: ``swanctl --list-sas --raw`` emits one ``list-sa event {...}`` block
  per IKE SA in vici's key=value wire format. The remote EAP identity
  (``remote-eap-id``) is the panel account id; CHILD_SA ``bytes-in`` /
  ``bytes-out`` are cumulative per SA. Rekeys create a new CHILD_SA under
  the same IKE SA, so bytes are summed across the IKE SA's children.
  Live-SA counters remain the source for presence/online and suspend —
  but NOT for accounting: they die with the SA, so a session that bursts
  and disconnects inside one recorder poll window loses its tail.
* IKEv2 accounting therefore reads the driver-owned nftables counters
  (see :class:`PoolCounterTracker`): one cumulative counter pair per pool
  IP, installed for the whole pool range at core start and never removed
  when an SA goes down. IP→user attribution comes from live SAs first,
  then charon's pool leases (``swanctl --list-pools`` keeps an offline
  lease per identity after teardown), then the tracker's last-known
  owner for that IP.
* GRE: ``ip -s -j link show dev <iface>`` JSON statistics (``rx.bytes`` /
  ``tx.bytes``) — cumulative kernel counters for the tunnel interface.
  GRE is site-to-site: these counters belong to the *inbound*, not a user.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from app.cores.stats import DeltaTracker


@dataclass(frozen=True, slots=True)
class IkeSession:
    ike_name: str
    ike_id: str
    remote_id: str
    remote_eap_id: str = ""
    remote_host: str = ""
    virtual_ip: str = ""
    state: str = ""
    established_seconds: int = 0
    bytes_in: int = 0   # received by server: client uplink
    bytes_out: int = 0  # sent by server: client downlink

    @property
    def account_id(self) -> str:
        return self.remote_eap_id or self.remote_id


_KV_RE = re.compile(r"([A-Za-z0-9_-]+)=([^\s{}]+)")


def _int(value: object) -> int:
    try:
        return max(0, int(str(value)))
    except (TypeError, ValueError):
        return 0


def parse_swanctl_raw(text: str) -> list[IkeSession]:
    """Parse ``swanctl --list-sas --raw`` output into IKE sessions.

    The raw format nests CHILD_SAs inside the IKE SA block; a flat key=value
    scan per block is sufficient because the keys we need (remote identity,
    per-child byte counters) never collide inside one block.
    """
    sessions: list[IkeSession] = []
    for chunk in str(text or "").split("list-sa event"):
        chunk = chunk.strip()
        if not chunk.startswith("{"):
            continue
        # IKE-level keys come FIRST in the block; CHILD_SA keys repeat some
        # of them (uniqueid, state) — first occurrence wins for scalars.
        pairs: dict[str, str] = {}
        for key, value in _KV_RE.findall(chunk):
            pairs.setdefault(key, value)
        if "uniqueid" not in pairs and "state" not in pairs:
            continue
        # CHILD_SA byte counters: every bytes-in/bytes-out occurrence after
        # the IKE-level keys belongs to a child; sum them all.
        bytes_in = sum(_int(v) for k, v in _KV_RE.findall(chunk) if k == "bytes-in")
        bytes_out = sum(_int(v) for k, v in _KV_RE.findall(chunk) if k == "bytes-out")
        remote_ts = pairs.get("remote-ts", "").strip("[]")
        virtual_ip = remote_ts.split("/")[0] if remote_ts else ""
        sessions.append(IkeSession(
            ike_name=pairs.get("name") or chunk[1:].split("{", 1)[0].strip(),
            ike_id=str(pairs.get("uniqueid", "")),
            remote_id=pairs.get("remote-id", ""),
            remote_eap_id=pairs.get("remote-eap-id", ""),
            remote_host=pairs.get("remote-host", ""),
            virtual_ip=virtual_ip,
            state=pairs.get("state", ""),
            established_seconds=_int(pairs.get("established")),
            bytes_in=bytes_in,
            bytes_out=bytes_out,
        ))
    return [s for s in sessions if s.state in ("ESTABLISHED", "")]


def parse_nft_pool_counters(text: str) -> dict[str, tuple[int, int]] | None:
    """Per-pool-IP cumulative counters from ``nft -j list chain`` JSON.

    Returns ``{ip: (uplink, downlink)}`` where uplink counts packets whose
    source is the pool IP (client → world, decapsulated by charon/XFRM and
    seen again on the forward hook) and downlink counts packets destined
    to it. Returns None when the payload is not the expected JSON listing
    (e.g. the table does not exist — the caller treats that as "no pool
    counters available", never as zeroes).
    """
    try:
        payload = json.loads(text or "")
    except ValueError:
        return None
    items = payload.get("nftables") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return None
    counters: dict[str, list[int]] = {}
    for item in items:
        rule = (item or {}).get("rule") if isinstance(item, dict) else None
        if not isinstance(rule, dict):
            continue
        field_name = ""
        address = ""
        nbytes: int | None = None
        for expr in rule.get("expr") or []:
            if not isinstance(expr, dict):
                continue
            match = expr.get("match")
            if isinstance(match, dict):
                left = (match.get("left") or {}).get("payload") or {}
                right = match.get("right")
                if left.get("protocol") == "ip" and isinstance(right, str):
                    field_name = str(left.get("field") or "")
                    address = right
            counter = expr.get("counter")
            if isinstance(counter, dict) and "bytes" in counter:
                nbytes = _int(counter.get("bytes"))
        if address and nbytes is not None and field_name in ("saddr", "daddr"):
            bucket = counters.setdefault(address, [0, 0])
            bucket[0 if field_name == "saddr" else 1] += nbytes
    return {ip: (pair[0], pair[1]) for ip, pair in counters.items()}


_LEASE_RE = re.compile(
    r"^\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(online|offline)\s+'([^']*)'")


def parse_swanctl_pool_leases(text: str) -> dict[str, str]:
    """``{virtual_ip: account_id}`` from human ``swanctl --list-pools``.

    charon's in-memory pools retain a lease per identity after the SA is
    gone (status ``offline``) — that retention is what lets a burst
    session that was never seen live still be attributed. The identity
    charon prints is the EAP identity, i.e. the panel account id.
    """
    leases: dict[str, str] = {}
    for line in str(text or "").splitlines():
        match = _LEASE_RE.match(line)
        if match:
            leases[match.group(1)] = match.group(3)
    return leases


@dataclass
class _PoolIpState:
    owner: str
    uplink: int = 0
    downlink: int = 0


class PoolCounterTracker:
    """Fold cumulative per-pool-IP nftables counters into per-user deltas.

    State per IP: the account the IP's current *epoch* belongs to plus the
    counter baseline already folded for that epoch. The recorder persists
    :meth:`snapshot` and hands it back via :meth:`restore`, so a panel
    restart resumes mid-epoch and folds every byte exactly once.

    Epoch change (pool IP reassigned to a different user): the previous
    owner's un-folded tail is ``counter − baseline − live_session_bytes``
    where ``live_session_bytes`` is the NEW owner's live CHILD_SA counters
    on this IP (a subset of the nft growth since the new session started).
    That tail folds to the previous owner; the baseline re-bases to
    ``counter − live_session_bytes`` under the new owner, so the new
    session's bytes fold exactly once on a later read — including after
    that session itself disconnects, because the nft counters persist.
    With no live session for the new owner (lease-only change), the whole
    delta folds to the previous owner and the baseline moves to the full
    counter under the new owner.

    Counter reset (rules reinstalled, table rebuilt, kernel counters back
    to zero): a counter below its baseline is a new generation — the
    current value is new traffic and folds whole (DeltaTracker
    semantics); deltas are never negative and never replayed.
    """

    def __init__(self) -> None:
        self._state: dict[str, _PoolIpState] = {}

    def observe(
        self, ip: str, owner: str | None, uplink: int, downlink: int,
        *, session_uplink: int = 0, session_downlink: int = 0,
    ) -> list[tuple[str, int, int]]:
        """Fold one IP's cumulative counters; return per-account deltas."""
        uplink, downlink = max(0, int(uplink)), max(0, int(downlink))
        session_uplink = max(0, int(session_uplink))
        session_downlink = max(0, int(session_downlink))
        state = self._state.get(ip)
        if state is None:
            if not owner:
                # No attribution yet: leave the bytes pending rather than
                # advancing a baseline nobody owns — a later read with a
                # lease/session owner folds them to that owner.
                return []
            self._state[ip] = _PoolIpState(owner, uplink, downlink)
            return [(owner, uplink, downlink)] if (uplink or downlink) else []
        owner = owner or state.owner
        if owner == state.owner:
            delta = (DeltaTracker._delta(uplink, state.uplink),
                     DeltaTracker._delta(downlink, state.downlink))
            state.uplink, state.downlink = uplink, downlink
            return [(owner, *delta)] if (delta[0] or delta[1]) else []
        # Epoch change: this IP now belongs to a different account.
        emissions: list[tuple[str, int, int]] = []
        start_up = max(0, uplink - session_uplink)
        start_down = max(0, downlink - session_downlink)
        tail = (start_up - state.uplink if start_up >= state.uplink else 0,
                start_down - state.downlink if start_down >= state.downlink else 0)
        if tail[0] or tail[1]:
            emissions.append((state.owner, tail[0], tail[1]))
        self._state[ip] = _PoolIpState(owner, start_up, start_down)
        return emissions

    def owner_of(self, ip: str) -> str | None:
        state = self._state.get(ip)
        return state.owner if state else None

    # ---- recorder persistence (usage_baselines) ----
    def snapshot(self) -> dict[str, tuple[int, int]]:
        """``{"<account>::ikev2::<ip>": (up, down)}`` for the recorder.

        The recorder persists these under ``strongswan:<key>`` and its
        restore path matches keys by account prefix, so the account id
        must lead the key (recorder rewind splits on ``::``).
        """
        return {
            f"{state.owner}::ikev2::{ip}": (state.uplink, state.downlink)
            for ip, state in self._state.items()
        }

    def restore(self, baselines: dict[str, tuple[int, int]]) -> None:
        for key, totals in (baselines or {}).items():
            parts = str(key).split("::")
            if len(parts) != 3 or parts[1] != "ikev2" or not parts[0]:
                continue
            try:
                up, down = int(totals[0]), int(totals[1])
            except (TypeError, ValueError, IndexError):
                continue
            self._state[parts[2]] = _PoolIpState(parts[0], max(0, up), max(0, down))


def parse_ip_link_counters(text: str) -> tuple[int, int] | None:
    """(rx_bytes, tx_bytes) from ``ip -s -j link show dev X`` JSON, or None."""
    try:
        rows = json.loads(text or "")
    except ValueError:
        return None
    if not isinstance(rows, list) or not rows:
        return None
    stats = (rows[0] or {}).get("stats64") or (rows[0] or {}).get("stats") or {}
    rx = stats.get("rx") or {}
    tx = stats.get("tx") or {}
    if "bytes" not in rx and "bytes" not in tx:
        return None
    return _int(rx.get("bytes")), _int(tx.get("bytes"))
