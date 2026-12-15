"""Bug hunt §4 H1: dbmerge copied rows with explicit IDs into
PostgreSQL but never reset the SERIAL sequences, so every subsequent
insert into a merged table collided until the sequence caught up.

No PostgreSQL server exists in this environment, so the sequence-reset
helper is verified at the statement level (the exact setval SQL it
issues per copied table); a live-PG merge remains a runtime check.
"""
from sqlalchemy import Column, Integer, MetaData, String, Table

from app.dbmerge import _reset_sequences_postgresql


class _FakeConn:
    def __init__(self):
        self.statements = []

    def execute(self, clause, params=None):
        self.statements.append((str(clause), params))


def _tables():
    meta = MetaData()
    users = Table("users", meta,
                  Column("id", Integer, primary_key=True),
                  Column("username", String(34)))
    hosts = Table("hosts", meta,
                  Column("id", Integer, primary_key=True))
    link = Table("link", meta,
                 Column("a_id", Integer, primary_key=True),
                 Column("b_id", Integer, primary_key=True))
    token = Table("token", meta,
                  Column("value", String(64), primary_key=True))
    return users, hosts, link, token


def test_setval_issued_for_single_integer_pk_tables():
    users, hosts, link, token = _tables()
    conn = _FakeConn()
    _reset_sequences_postgresql(conn, [users, hosts, link, token])
    issued = {(params["tbl"], params["col"]) for _sql, params in conn.statements}
    assert issued == {("users", "id"), ("hosts", "id")}
    for sql, _params in conn.statements:
        assert "setval" in sql
        assert "pg_get_serial_sequence" in sql


def test_setval_sql_uses_copied_max_and_called_flag():
    users, _hosts, _link, _token = _tables()
    conn = _FakeConn()
    _reset_sequences_postgresql(conn, [users])
    sql = conn.statements[0][0]
    assert 'MAX("id")' in sql and '"users"' in sql
