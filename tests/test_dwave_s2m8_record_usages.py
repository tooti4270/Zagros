"""Bug hunt §2 M8: the legacy node-usage recorder reads Xray outbound
counters with reset=True — Xray forgets the bytes at read time — and
then writes through safe_execute, whose non-MySQL path had NO retry:
a transient SQLite "database is locked" (recorder + review + API all
write concurrently) lost that interval's node/system totals forever,
with no log from the job itself. Writes must retry transient locks,
and the job must log failures loudly instead of vanishing.
"""
import logging

import pytest
from sqlalchemy.exc import OperationalError

from app.jobs import record_usages


class _FakeConn:
    def __init__(self, failures):
        self.failures = failures
        self.calls = 0

    def execute(self, stmt, params=None):
        self.calls += 1
        if self.calls <= self.failures:
            raise OperationalError("UPDATE ...", {}, Exception("database is locked"))


class _FakeBind:
    name = "sqlite"


class _FakeDB:
    def __init__(self, failures):
        self.bind = _FakeBind()
        self._conn = _FakeConn(failures)
        self.commits = 0
        self.rollbacks = 0

    def connection(self):
        return self._conn

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


def test_safe_execute_retries_transient_lock():
    db = _FakeDB(failures=2)
    record_usages.safe_execute(db, "stmt")
    assert db._conn.calls == 3
    assert db.commits == 1


def test_safe_execute_still_raises_non_transient():
    class _Boom:
        name = "sqlite"

    class _Conn:
        def execute(self, stmt, params=None):
            raise OperationalError("UPDATE ...", {}, Exception("no such table: system"))

    class _DB:
        bind = _Boom()

        def connection(self):
            return _Conn()

        def commit(self):
            pass

        def rollback(self):
            pass

    with pytest.raises(OperationalError):
        record_usages.safe_execute(_DB(), "stmt")


def test_record_node_usages_logs_instead_of_vanishing(monkeypatch, caplog):
    class _Stat:
        def __init__(self, link, value):
            self.link = link
            self.value = value

    class _Api:
        def get_outbounds_stats(self, reset=True, timeout=10):
            assert reset is True
            return [_Stat("uplink", 100), _Stat("downlink", 50)]

    monkeypatch.setattr(record_usages, "xray",
                        type("X", (), {"api": _Api()})())

    def _boom(db, stmt, params=None):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(record_usages, "safe_execute", _boom)
    with caplog.at_level(logging.ERROR, logger="app.jobs.record_usages"):
        record_usages.record_node_usages()  # must NOT raise
    assert any("record_node_usages" in r.message or "disk on fire" in r.message
               for r in caplog.records), caplog.records
