"""Durable accounting for the OpenConnect (ocserv) core.

Two real ocserv sources, one ledger, counted exactly once (the PPTP model):

* interim polls — ``occtl --json show users`` carries each live session's
  cumulative RX/TX counters, keyed by the ocserv session ``ID``;
* finals — ocserv's disconnect script receives ``STATS_BYTES_IN`` /
  ``STATS_BYTES_OUT`` environment counters for the closing session.

The ledger stores, per (session id), the last-observed raw counters and
advances cumulative per-account totals transactionally, so interim and
final values for the same session can never be counted twice and panel
restarts do not replay traffic.

Session identity (closure item 2): a ledger row is *matched* by ocserv
session id alone, but a session is *identified* — for fold idempotency —
by ``(account, session id, connected-at epoch)``.  Every component comes
from ocserv's own session data (occtl's ``raw_connected_at`` for interim
polls; ``now − STATS_DURATION`` for disconnect finals), never from
ledger-local state, so the identity is stable across a core reinstall
that wipes this ledger and starts it empty: the re-presented session
carries the same identity and the panel-side fold recognises it.
"""
from __future__ import annotations

import os
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from app.cores.drivers.openconnect.stats import OcservSession


def session_identity(account_id: str, session_id: str, connected_at: int) -> str:
    """Stable identity of one ocserv session, from ocserv's own data only.

    ``|`` cannot appear in account ids (driver account regex) or in the
    numeric session id / epoch, so the encoding is unambiguous.
    """
    return f"{account_id}|{session_id}|{max(0, int(connected_at))}"


@dataclass(frozen=True, slots=True)
class LedgerSession:
    """One session's cumulative counters as the ledger currently knows them."""

    identity: str
    account_id: str
    session_id: str
    connected_at: int
    uplink: int
    downlink: int
    closed: bool


class OpenConnectAccountingLedger:
    def __init__(self, path: str) -> None:
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(Path(path).parent, 0o700)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        os.chmod(self.path, 0o600)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        for suffix in ("-wal", "-shm"):
            candidate = self.path + suffix
            if os.path.exists(candidate):
                os.chmod(candidate, 0o600)
        return db

    def _init(self) -> None:
        with self._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS totals (
                    account_id TEXT PRIMARY KEY,
                    uplink INTEGER NOT NULL DEFAULT 0 CHECK(uplink >= 0),
                    downlink INTEGER NOT NULL DEFAULT 0 CHECK(downlink >= 0)
                );
                CREATE TABLE IF NOT EXISTS active (
                    session_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    uplink INTEGER NOT NULL CHECK(uplink >= 0),
                    downlink INTEGER NOT NULL CHECK(downlink >= 0),
                    connected_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS closed (
                    session_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    uplink INTEGER NOT NULL CHECK(uplink >= 0),
                    downlink INTEGER NOT NULL CHECK(downlink >= 0),
                    connected_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS session_history (
                    identity TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    connected_at INTEGER NOT NULL DEFAULT 0,
                    uplink INTEGER NOT NULL DEFAULT 0 CHECK(uplink >= 0),
                    downlink INTEGER NOT NULL DEFAULT 0 CHECK(downlink >= 0),
                    closed INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            # Ledgers written before session identity was tracked lack the
            # connected_at columns; add them in place FIRST (rows keep 0 =
            # unknown, which degrades identity to (account, session id)) —
            # the backfill below SELECTs the column, so it must exist
            # before the backfill runs.
            for table in ("active", "closed"):
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                if "connected_at" not in columns:
                    db.execute(
                        f"ALTER TABLE {table} ADD COLUMN "
                        "connected_at INTEGER NOT NULL DEFAULT 0")
            # Backfill the history for ledgers written before it existed:
            # a stored row's counters are exactly what the totals logic
            # attributed to that session (single-generation ledgers — the
            # only kind the old code could produce per session id).
            if not db.execute("SELECT 1 FROM session_history LIMIT 1").fetchone():
                for table, closed in (("active", 0), ("closed", 1)):
                    for session_id, account_id, up, down, connected_at in db.execute(
                            f"SELECT session_id,account_id,uplink,downlink,"
                            f"connected_at FROM {table}").fetchall():
                        db.execute(
                            """INSERT OR IGNORE INTO
                               session_history(identity,account_id,session_id,
                                               connected_at,uplink,downlink,closed)
                               VALUES(?,?,?,?,?,?,?)""",
                            (session_identity(account_id, session_id, connected_at),
                             account_id, session_id, int(connected_at),
                             int(up), int(down), closed))
        os.chmod(self.path, 0o600)

    @staticmethod
    def _delta(current: int, previous: int) -> int:
        current, previous = max(0, int(current)), max(0, int(previous))
        return current - previous if current >= previous else current

    @staticmethod
    def _add(db: sqlite3.Connection, account_id: str, up: int, down: int) -> None:
        db.execute(
            """INSERT INTO totals(account_id,uplink,downlink) VALUES(?,?,?)
               ON CONFLICT(account_id) DO UPDATE SET
                 uplink=uplink+excluded.uplink,
                 downlink=downlink+excluded.downlink""",
            (account_id, max(0, int(up)), max(0, int(down))),
        )

    @staticmethod
    def _attribute(
        db: sqlite3.Connection, *, account_id: str, session_id: str,
        connected_at: int, added_up: int, added_down: int, closed: bool,
    ) -> None:
        """Credit the exact delta just added to ``totals`` to one identity.

        History counters are *attributed* bytes — the sum of the deltas
        the totals logic granted this session identity — so per-account
        sums over the history always equal ``totals``, even when ocserv
        reuses a session id for a later generation.
        """
        if not session_id:
            return
        db.execute(
            """INSERT INTO session_history(identity,account_id,session_id,
                                           connected_at,uplink,downlink,closed)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(identity) DO UPDATE SET
                 uplink=uplink+excluded.uplink,
                 downlink=downlink+excluded.downlink,
                 closed=MAX(closed, excluded.closed)""",
            (session_identity(account_id, session_id, connected_at),
             account_id, session_id, max(0, int(connected_at)),
             max(0, int(added_up)), max(0, int(added_down)),
             1 if closed else 0),
        )

    def observe(self, sessions: Iterable[OcservSession]) -> dict[str, tuple[int, int]]:
        """Advance totals from live occtl counters; return cumulative totals."""
        with self._connect() as db:
            for session in sessions:
                previous = db.execute(
                    "SELECT account_id,uplink,downlink,connected_at "
                    "FROM active WHERE session_id=?",
                    (session.session_id,),
                ).fetchone()
                same = previous and previous[0] == session.username
                prev_up = int(previous[1]) if same else 0
                prev_down = int(previous[2]) if same else 0
                added_up = self._delta(session.rx_bytes, prev_up)
                added_down = self._delta(session.tx_bytes, prev_down)
                self._add(db, session.username, added_up, added_down)
                # The poll describes the LIVE session: its timestamp is
                # the identity.  Only a poll without one inherits the
                # stored value.
                connected_at = max(0, int(session.connected_at_epoch))
                if not connected_at and same:
                    connected_at = int(previous[3])
                self._attribute(
                    db, account_id=session.username,
                    session_id=session.session_id, connected_at=connected_at,
                    added_up=added_up, added_down=added_down, closed=False)
                db.execute(
                    """INSERT INTO active(session_id,account_id,uplink,downlink,connected_at)
                       VALUES(?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET
                         account_id=excluded.account_id,
                         uplink=excluded.uplink,
                         downlink=excluded.downlink,
                         connected_at=CASE WHEN excluded.connected_at > 0
                                           THEN excluded.connected_at
                                           ELSE active.connected_at END""",
                    (session.session_id, session.username,
                     max(0, session.rx_bytes), max(0, session.tx_bytes),
                     max(0, int(session.connected_at_epoch))),
                )
            return self._totals(db)

    def record_final(
        self, session_id: str, account_id: str, bytes_in: int, bytes_out: int,
        *, connected_at: int = 0,
    ) -> None:
        """Close one session, adding only bytes not emitted by interim polls.

        ``connected_at`` is the session's connect epoch as derived by the
        caller from ocserv's own data (disconnect hook: now −
        STATS_DURATION).  An interim-observed value already in the ledger
        wins — it came straight from occtl — and the caller's value only
        fills a session no poll ever saw.
        """
        if not account_id:
            return
        with self._connect() as db:
            previous = None
            closed = None
            if session_id:
                previous = db.execute(
                    "SELECT account_id,uplink,downlink,connected_at "
                    "FROM active WHERE session_id=?",
                    (session_id,),
                ).fetchone()
                closed = db.execute(
                    "SELECT account_id,uplink,downlink,connected_at "
                    "FROM closed WHERE session_id=?",
                    (session_id,),
                ).fetchone()
            # An exact replay of an already-recorded final (same session id
            # AND same counters) adds nothing. ocserv restarts reuse low
            # session ids, so a *different* final for the same id is a new
            # session and is delta-ed against the tombstone instead.
            if (closed and closed[0] == account_id
                    and int(closed[1]) == max(0, int(bytes_in))
                    and int(closed[2]) == max(0, int(bytes_out))):
                return
            prev_up = int(previous[1]) if previous and previous[0] == account_id else 0
            prev_down = int(previous[2]) if previous and previous[0] == account_id else 0
            if previous is None and closed and closed[0] == account_id:
                prev_up, prev_down = int(closed[1]), int(closed[2])
            added_up = self._delta(bytes_in, prev_up)
            added_down = self._delta(bytes_out, prev_down)
            self._add(db, account_id, added_up, added_down)
            if session_id:
                # Identity timestamp: the interim-observed value is
                # authoritative; then an existing tombstone's; then the
                # caller's hook-derived value.
                known_at = 0
                if previous and previous[0] == account_id:
                    known_at = int(previous[3])
                if not known_at and closed and closed[0] == account_id:
                    known_at = int(closed[3])
                if not known_at:
                    known_at = max(0, int(connected_at))
                db.execute("DELETE FROM active WHERE session_id=?", (session_id,))
                db.execute(
                    """INSERT INTO closed(session_id,account_id,uplink,downlink,connected_at)
                       VALUES(?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET
                         account_id=excluded.account_id,
                         uplink=excluded.uplink,
                         downlink=excluded.downlink,
                         connected_at=CASE WHEN closed.connected_at > 0
                                            THEN closed.connected_at
                                            ELSE excluded.connected_at END""",
                    (session_id, account_id,
                     max(0, int(bytes_in)), max(0, int(bytes_out)), known_at),
                )
                # The identity this final closes: the live row's session
                # when there is one; otherwise the caller's own derived
                # timestamp (a new generation the tombstone cannot name);
                # otherwise the tombstone's.
                if previous and previous[0] == account_id:
                    identity_at = int(previous[3]) or max(0, int(connected_at))
                elif connected_at:
                    identity_at = max(0, int(connected_at))
                else:
                    identity_at = known_at
                self._attribute(
                    db, account_id=account_id, session_id=session_id,
                    connected_at=identity_at,
                    added_up=added_up, added_down=added_down, closed=True)

    def session_counters(self) -> list[LedgerSession]:
        """Every session the ledger knows, with its stable identity.

        Counters are the bytes the ledger attributed to that identity
        (see ``_attribute``): per account they sum exactly to ``totals``.
        A reused session id appears once per identity (its
        ``connected_at`` differs), which is exactly what the fold layer
        needs to tell a re-presented old session apart from a genuinely
        new one.
        """
        with self._connect() as db:
            return [
                LedgerSession(
                    identity=str(identity),
                    account_id=str(account_id), session_id=str(session_id),
                    connected_at=int(connected_at),
                    uplink=int(up), downlink=int(down), closed=bool(closed))
                for identity, account_id, session_id, connected_at, up, down, closed
                in db.execute(
                    "SELECT identity,account_id,session_id,connected_at,"
                    "uplink,downlink,closed FROM session_history").fetchall()
            ]

    def totals(self) -> dict[str, tuple[int, int]]:
        with self._connect() as db:
            return self._totals(db)

    @staticmethod
    def _totals(db: sqlite3.Connection) -> dict[str, tuple[int, int]]:
        return {
            str(account): (int(up), int(down))
            for account, up, down in db.execute(
                "SELECT account_id,uplink,downlink FROM totals"
            ).fetchall()
        }

    def forget_account(self, account_id: str, *, purge_totals: bool = False) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM active WHERE account_id=?", (account_id,))
            if purge_totals:
                db.execute("DELETE FROM totals WHERE account_id=?", (account_id,))


def hook_from_environment(db_path: str) -> None:
    """Entry used by the mode-0700 ocserv disconnect script.

    ocserv passes USERNAME, ID (session id) and the authoritative session
    finals STATS_BYTES_IN / STATS_BYTES_OUT to the disconnect script,
    plus STATS_DURATION (session lifetime in seconds).  The script gets
    no connect timestamp, so the session's connect epoch is derived as
    ``now − STATS_DURATION`` — still ocserv's own session data, so the
    resulting session identity matches the one interim occtl polls saw
    (their ``raw_connected_at``) and survives a core reinstall.
    """
    try:
        account_id = os.environ.get("USERNAME", "")
        session_id = os.environ.get("ID", "")
        received = int(os.environ.get("STATS_BYTES_IN", "0") or 0)
        sent = int(os.environ.get("STATS_BYTES_OUT", "0") or 0)
        duration = int(os.environ.get("STATS_DURATION", "0") or 0)
    except ValueError:
        return
    if not account_id:
        return
    connected_at = int(time.time()) - duration if duration > 0 else 0
    OpenConnectAccountingLedger(db_path).record_final(
        session_id, account_id, received, sent, connected_at=connected_at)
