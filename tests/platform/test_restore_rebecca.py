"""Rebecca (.rbbackup) import — item 1 of the Rebecca-parity programme.

The fixture is built from Rebecca's real export format (backup package):
a tar.gz holding ``manifest.json`` (format=rebecca-backup, version=1) and
``database.sqlite3`` with the v2 schema (user_credentials / service_admins
/ auth_secrets). Variants cover the MySQL-dump payload, the legacy JSON
payload, and the pre-v2 table names.

Run: pytest tests/platform/test_restore_rebecca.py -q
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.persistence.base import create_schema, create_session_factory  # noqa: E402
from app.persistence.cipher import SecretsCipher  # noqa: E402
from app.persistence import repositories as repos  # noqa: E402
from app.platform import restore_service, restore_sources  # noqa: E402
from app.utils.passwords import hash_password, verify_password  # noqa: E402

SUB_SECRET = "rebecca-sub-secret-0123456789abcdef"
VLESS_UUID = "11111111-2222-3333-4444-555555555555"


def build_rebecca_db(path: Path, *, v2: bool = True) -> Path:
    """A small but complete Rebecca database."""
    con = sqlite3.connect(path)
    cred = "user_credentials" if v2 else "proxies"
    links = "service_admins" if v2 else "admins_services"
    secrets = "auth_secrets" if v2 else "jwt"
    sub_col = "subscription_token" if v2 else "subadress"
    con.executescript(f"""
    CREATE TABLE admins (id INTEGER PRIMARY KEY, username VARCHAR(34),
        hashed_password VARCHAR(128), created_at DATETIME, role VARCHAR(32),
        permissions TEXT, telegram_id BIGINT, users_usage BIGINT,
        lifetime_usage BIGINT, created_traffic BIGINT,
        deleted_users_usage BIGINT, data_limit BIGINT,
        traffic_limit_mode VARCHAR(15), use_service_traffic_limits INTEGER,
        expire INTEGER, users_limit INTEGER, status VARCHAR(32));
    CREATE TABLE services (id INTEGER PRIMARY KEY, name VARCHAR(128),
        description VARCHAR(256), flow VARCHAR(255), used_traffic BIGINT,
        lifetime_used_traffic BIGINT, users_usage BIGINT,
        usage_coefficient REAL, subscription_placeholder_settings TEXT,
        created_at DATETIME, updated_at DATETIME);
    CREATE TABLE {links} (admin_id INTEGER, service_id INTEGER,
        used_traffic BIGINT, lifetime_used_traffic BIGINT,
        created_traffic BIGINT, deleted_users_usage BIGINT,
        data_limit BIGINT, traffic_limit_mode VARCHAR(15),
        show_user_traffic INTEGER, users_limit INTEGER,
        delete_user_usage_limit_enabled INTEGER,
        delete_user_usage_limit BIGINT, usage_coefficient REAL,
        PRIMARY KEY (admin_id, service_id));
    CREATE TABLE hosts (id INTEGER PRIMARY KEY, remark VARCHAR(256),
        address VARCHAR(256), port INTEGER, sort INTEGER, path VARCHAR(256),
        sni VARCHAR(1000), host VARCHAR(1000), security VARCHAR(32),
        alpn VARCHAR(32), fingerprint VARCHAR(32), inbound_tag VARCHAR(256),
        allowinsecure INTEGER, is_disabled INTEGER, mux_enable INTEGER,
        fragment_setting VARCHAR(100), noise_setting VARCHAR(2000),
        random_user_agent INTEGER, use_sni_as_host INTEGER,
        finalmask TEXT, address_options TEXT);
    CREATE TABLE service_hosts (service_id INTEGER, host_id INTEGER,
        sort INTEGER, PRIMARY KEY (service_id, host_id));
    CREATE TABLE inbounds (id INTEGER PRIMARY KEY, tag VARCHAR(256),
        usage_coefficient REAL);
    CREATE TABLE xray_config (id INTEGER PRIMARY KEY, data TEXT);
    CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(34),
        credential_key VARCHAR(64), {sub_col} VARCHAR(255), flow VARCHAR(128),
        status VARCHAR(32), used_traffic BIGINT, data_limit BIGINT,
        data_limit_reset_strategy VARCHAR(32), expire INTEGER,
        admin_id INTEGER, service_id INTEGER, sub_revoked_at DATETIME,
        created_at DATETIME, note VARCHAR(500), telegram_id VARCHAR(128),
        contact_number VARCHAR(64), on_hold_expire_duration BIGINT,
        on_hold_timeout DATETIME, ip_limit INTEGER,
        auto_delete_in_days INTEGER, speed_limit_kbps INTEGER);
    CREATE TABLE {cred} (id INTEGER PRIMARY KEY, user_id INTEGER,
        type VARCHAR(32), settings TEXT);
    CREATE TABLE exclude_inbounds_association (proxy_id INTEGER,
        inbound_tag VARCHAR(256));
    CREATE TABLE next_plans (id INTEGER PRIMARY KEY, user_id INTEGER,
        position INTEGER, data_limit BIGINT, expire INTEGER,
        add_remaining_traffic INTEGER, fire_on_either INTEGER,
        increase_data_limit INTEGER, start_on_first_connect INTEGER,
        trigger_on VARCHAR(16));
    CREATE TABLE nodes (id INTEGER PRIMARY KEY, name VARCHAR(256),
        address VARCHAR(256), port INTEGER, api_port INTEGER,
        usage_coefficient REAL, uplink BIGINT, downlink BIGINT,
        certificate TEXT, certificate_key TEXT);
    CREATE TABLE {secrets} (id INTEGER PRIMARY KEY, secret_key VARCHAR(64),
        subscription_secret_key VARCHAR(64), admin_secret_key VARCHAR(64));
    CREATE TABLE telegram_settings (id INTEGER PRIMARY KEY, token TEXT);
    """)
    con.execute("INSERT INTO admins VALUES (1,'boss',?,'2026-01-01 00:00:00',"
                "'full_access',NULL,111,0,0,0,0,NULL,'used_traffic',0,NULL,"
                "NULL,'active')", (hash_password("boss-pass"),))
    con.execute("INSERT INTO admins VALUES (2,'reseller1',?,"
                "'2026-01-02 00:00:00','reseller','{\"users\":{}}',222,5000,"
                "9000,7000,100,107374182400,'created_traffic',1,1893456000,"
                "50,'active')", (hash_password("reseller-pass"),))
    con.execute("INSERT INTO admins VALUES (3,'gone',?,'2026-01-03 00:00:00',"
                "'standard',NULL,NULL,0,0,0,0,NULL,'used_traffic',0,NULL,"
                "NULL,'disabled')", (hash_password("gone-pass"),))
    con.execute("INSERT INTO services VALUES (10,'gold','Gold plan',NULL,"
                "12345,99999,12345,1.5,'{}','2026-01-01','2026-01-01')")
    con.execute("INSERT INTO services VALUES (11,'silver',NULL,NULL,0,0,0,"
                "1.0,'{}','2026-01-01','2026-01-01')")
    con.execute(f"INSERT INTO {links} VALUES (2,10,4000,8000,6000,50,"
                "53687091200,'used_traffic',1,20,0,NULL,2.0)")
    con.execute("INSERT INTO hosts VALUES (100,'DE Reality','de.example.com',"
                "443,0,NULL,'www.example.com',NULL,'inbound_default','none',"
                "'chrome','VLESS Reality',0,0,0,NULL,NULL,0,0,NULL,NULL)")
    con.execute("INSERT INTO hosts VALUES (101,'DE Trojan','de.example.com',"
                "8443,1,'/ws','trojan.example.com','trojan.example.com','tls',"
                "'h2','firefox','Trojan WS',1,0,1,NULL,NULL,0,0,"
                "'{\"mask\":1}',NULL)")
    con.execute("INSERT INTO hosts VALUES (102,'Old host','old.example.com',"
                "443,2,NULL,NULL,NULL,'inbound_default','none','none',"
                "'VLESS Reality',0,1,0,NULL,NULL,0,0,NULL,NULL)")
    con.execute("INSERT INTO service_hosts VALUES (10,100,0)")
    con.execute("INSERT INTO service_hosts VALUES (10,101,1)")
    con.execute("INSERT INTO service_hosts VALUES (10,102,2)")
    con.execute("INSERT INTO service_hosts VALUES (11,100,0)")
    con.execute("INSERT INTO inbounds VALUES (1,'VLESS Reality',1.0)")
    con.execute("INSERT INTO inbounds VALUES (2,'Trojan WS',1.0)")
    con.execute("INSERT INTO inbounds VALUES (3,'WG In',2.0)")
    xray = {"inbounds": [
        {"tag": "VLESS Reality", "listen": "0.0.0.0", "port": 443,
         "protocol": "vless", "settings": {"clients": [], "decryption": "none"},
         "streamSettings": {"network": "tcp", "security": "reality",
                            "realitySettings": {
                                "dest": "www.example.com:443",
                                "serverNames": ["www.example.com"],
                                "privateKey": "x" * 43,
                                "shortIds": ["ab12"]}}},
        {"tag": "Trojan WS", "port": 8443, "protocol": "trojan",
         "settings": {"clients": []},
         "streamSettings": {"network": "ws", "security": "tls",
                            "wsSettings": {"path": "/ws",
                                           "headers": {"Host": "trojan.example.com"}},
                            "tlsSettings": {"serverName": "trojan.example.com",
                                            "alpn": ["h2"]}}},
        {"tag": "WG In", "port": 51820, "protocol": "wireguard",
         "settings": {"secretKey": "y" * 43}},
    ]}
    con.execute("INSERT INTO xray_config VALUES (1,?)", (json.dumps(xray),))
    users = [
        (1000, "alice", "0123456789abcdef0123456789abcdef", "", "xtls-rprx-vision", "active", 2048,
         10737418240, "month", 1893456000, 2, 10, None,
         "2026-02-01 10:00:00", "vip", "999", "+100", None, None, 3, None, 0),
        (1001, "bob", None, "bob-custom", None, "on_hold", 0, 5368709120,
         "no_reset", None, 2, 10, None, "2026-02-02 10:00:00", None, None,
         None, 2592000, None, 0, 30, 5500),
        (1002, "carol", None, "", None, "limited", 10737418240, 10737418240,
         "no_reset", 1893456000, 1, None, None, "2026-02-03 10:00:00",
         None, None, None, None, None, 0, None, 0),
        (1003, "dave", None, "", None, "deleted", 0, None, "no_reset", None,
         1, 11, None, "2026-02-04 10:00:00", None, None, None, None, None,
         0, None, 0),
    ]
    con.executemany(
        f"INSERT INTO users VALUES ({','.join('?' * 22)})", users)
    con.executemany(f"INSERT INTO {cred} VALUES (?,?,?,?)", [
        (1, 1000, "vless", json.dumps({"id": VLESS_UUID})),
        (2, 1000, "trojan", json.dumps({"password": "alice-trojan"})),
        (3, 1001, "shadowsocks",
         json.dumps({"password": "bob-ss", "method": "chacha20-poly1305"})),
        (4, 1002, "hysteria", json.dumps({"password": "carol-hy"})),
        (5, 1003, "vless", json.dumps({"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"})),
    ])
    con.execute("INSERT INTO exclude_inbounds_association VALUES (2,'Trojan WS')")
    con.execute("INSERT INTO next_plans VALUES (1,1000,0,21474836480,"
                "2592000,1,0,0,1,'either')")
    con.execute("INSERT INTO next_plans VALUES (2,1000,1,10737418240,"
                "2592000,0,1,1,0,'traffic')")
    con.execute("INSERT INTO nodes VALUES (1,'de-node','203.0.113.9',62050,"
                "62051,1.2,1000,2000,'CERT','KEY')")
    con.execute(f"INSERT INTO {secrets} VALUES (1,'base-secret',?,"
                "'admin-secret')", (SUB_SECRET,))
    con.execute("INSERT INTO telegram_settings VALUES (1,'bot-token')")
    con.commit()
    con.close()
    return path


def make_rbbackup(path: Path, db: Path, *, payload: str = "sqlite") -> Path:
    """Wrap a database in Rebecca's archive shape."""
    if payload == "sqlite":
        payload_name, payload_type = "database.sqlite3", "sqlite-file"
        payload_bytes = db.read_bytes()
    elif payload == "legacy-json":
        payload_name, payload_type = "", ""
        con = sqlite3.connect(db)
        tables = []
        for (name,) in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"):
            cur = con.execute(f"SELECT * FROM {name}")  # noqa: S608
            cols = [d[0] for d in cur.description]
            tables.append({"name": name, "columns": cols,
                           "rows": [dict(zip(cols, r)) for r in cur]})
        con.close()
        payload_bytes = json.dumps(
            {"format": "rebecca-backup", "version": 1,
             "tables": tables}).encode()
        payload_name = "database.json"
    manifest = {
        "format": "rebecca-backup", "version": 1, "scope": "database",
        "created_at": "2026-12-11T00:00:00Z",
        "database": {"url_dialect": "sqlite", "source_url_dialect": "sqlite",
                     "payload": payload_name if payload == "sqlite" else "",
                     "payload_type": payload_type, "tables": 14, "rows": 30},
        "paths": [],
    }
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("manifest.json", json.dumps(manifest).encode()),
                           (payload_name, payload_bytes)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


@pytest.fixture()
def session_factory(tmp_path):
    factory = create_session_factory(f"sqlite:///{tmp_path / 'platform.db'}")
    create_schema(factory)
    return factory


@pytest.fixture()
def legacy_db(tmp_path, monkeypatch):
    """Private legacy store; GetDB rebound to it (bind_rhost reads it)."""
    def _ours(name):
        return name == "config" or name == "app" or name.startswith("app.")

    saved = {name: mod for name, mod in sys.modules.items() if _ours(name)}
    os.environ.setdefault(
        "SQLALCHEMY_DATABASE_URL",
        f"sqlite:///{tempfile.mkdtemp(prefix='zagros-legacy-')}/panel.db")
    try:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        import app.db
        import app.db.models  # noqa: F401
        from app.db.base import Base

        engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}",
                               connect_args={"check_same_thread": False})
        Base.metadata.create_all(engine)
        factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        @contextmanager
        def _getdb():
            session = factory()
            try:
                yield session
            finally:
                session.close()

        monkeypatch.setattr(app.db, "GetDB", _getdb)
        yield factory
        engine.dispose()
    finally:
        for name in [n for n in sys.modules if _ours(n)]:
            if name not in saved:
                del sys.modules[name]
        sys.modules.update(saved)


def _import_kwargs(session_factory, legacy_db):
    cipher = SecretsCipher.from_master_secret("s" * 32)
    return dict(session_factory=session_factory, cipher=cipher,
                users_repo=repos.UserRepository(session_factory, cipher),
                legacy_session_factory=legacy_db)


# --------------------------------------------------------------------------- #
def test_reader_maps_the_graph_and_names_the_rest(tmp_path):
    db = build_rebecca_db(tmp_path / "database.sqlite3")
    snapshot, notes = restore_sources.read_rebecca(db)

    assert [u["username"] for u in snapshot.users] == \
        ["alice", "bob", "carol", "dave"]
    alice = snapshot.users[0]
    assert alice["service_id"] == 10 and alice["admin_username"] == "reseller1"
    assert alice["ip_limit"] == 3 and alice["credential_key"] == "0123456789abcdef0123456789abcdef"
    bob = snapshot.users[1]
    assert bob["status"] == "on_hold"
    assert bob["on_hold_expire_duration"] == 2592000
    assert bob["download_limit_mbps"] == 6  # 5500 kbps rounded, reported
    # user-level flow injected into the vless credential
    vless = next(p for p in snapshot.proxies if p["type"] == "vless"
                 and p["user_id"] == 1000)
    assert vless["settings"]["flow"] == "xtls-rprx-vision"
    assert snapshot.excluded_inbounds == [
        {"proxy_id": 2, "inbound_tag": "Trojan WS"}]

    assert [s["name"] for s in snapshot.services] == ["gold", "silver"]
    assert snapshot.services[0]["usage_coefficient"] == 1.5
    assert len(snapshot.service_hosts) == 4
    assert len(snapshot.service_admins) == 1
    assert snapshot.service_admins[0]["usage_coefficient"] == 2.0
    assert len(snapshot.next_plans) == 2
    # Rebecca 'traffic' trigger maps onto Zagros 'data' (enum-validated
    # on every user response — a raw copy would 500 the user list)
    assert snapshot.next_plans[1]["trigger_on"] == "data"

    admins = {a["username"]: a for a in snapshot.admins}
    assert admins["boss"]["is_sudo"] is True
    assert admins["reseller1"]["is_sudo"] is False
    assert admins["reseller1"]["traffic_alloc_limit"] == 107374182400
    assert admins["reseller1"]["max_users"] == 50
    assert admins["reseller1"]["use_service_limits"] is True
    assert notes["generated_admin_passwords"] == {}  # bcrypt kept as-is
    assert notes["source_jwt_secret"] == SUB_SECRET

    # inbounds: two wizard specs, wireguard named as unmapped
    assert [i["tag"] for i in snapshot.inbounds] == \
        ["VLESS Reality", "Trojan WS"]
    reality = snapshot.inbounds[0]
    assert reality["settings"]["security"] == "reality"
    assert reality["settings"]["sni"] == "www.example.com"
    unmapped = "\n".join(notes["unmapped"])
    assert "WG In" in unmapped and "wireguard" in unmapped
    assert "telegram bot settings" in unmapped
    assert "custom subscription address" in unmapped
    assert "finalmask" in unmapped
    assert "permission matrix" in unmapped
    assert "re-pair" in unmapped  # node credentials


def test_reader_tolerates_pre_v2_schema(tmp_path):
    db = build_rebecca_db(tmp_path / "old.sqlite3", v2=False)
    snapshot, notes = restore_sources.read_rebecca(db)
    assert len(snapshot.users) == 4 and len(snapshot.proxies) == 5
    assert len(snapshot.service_admins) == 1
    assert notes["source_jwt_secret"] == SUB_SECRET
    detected = restore_sources.identify_database(db)
    assert detected["source"] == "rebecca"


def test_identify_v2_database(tmp_path):
    db = build_rebecca_db(tmp_path / "database.sqlite3")
    detected = restore_sources.identify_database(db)
    assert detected["source"] == "rebecca" and detected["confidence"] == 1.0


def test_preview_writes_nothing_and_reports_unmapped(
        tmp_path, session_factory, legacy_db):
    archive = make_rbbackup(tmp_path / "rebecca-database-x.rbbackup",
                            build_rebecca_db(tmp_path / "database.sqlite3"))
    report = restore_service.inspect(
        archive, "rebecca", **_import_kwargs(session_factory, legacy_db))
    assert report.dry_run and report.ok
    assert report.counts["users"] == 4
    assert report.counts["services"] == 2
    assert report.counts["next_plans"] == 2
    assert report.counts["services_created"] == 2
    assert report.counts["users_assigned_to_service"] == 3
    assert any("not imported:" in n and "telegram" in n
               for n in report.notes)
    assert any("Rebecca backup manifest" in s for s in report.steps)
    # nothing written anywhere
    from app.db.models import Admin, User
    from app.persistence.models import ServiceModel, UserModel
    with legacy_db() as db:
        assert db.query(User).count() == 0
        assert db.query(Admin).count() == 0
    with session_factory() as s:
        assert s.query(UserModel).count() == 0
        assert s.query(ServiceModel).count() == 0


def test_apply_rebuilds_everything_and_is_idempotent(
        tmp_path, session_factory, legacy_db):
    from app.db.models import Admin, NextPlan, ProxyHost, User
    from app.persistence.models import (RHostModel, ServiceAdminModel,
                                        ServiceHostModel, ServiceModel)
    from app.platform.restore_rebecca import apply_rebecca_extras

    archive = make_rbbackup(tmp_path / "rebecca-database-x.rbbackup",
                            build_rebecca_db(tmp_path / "database.sqlite3"))
    kwargs = _import_kwargs(session_factory, legacy_db)
    for _round in (1, 2):  # second run must converge, not duplicate
        report = restore_service.restore_foreign(archive, "rebecca", **kwargs)
        assert report.pending_extras is not None
        extras = apply_rebecca_extras(
            report.pending_extras, session_factory=session_factory,
            legacy_session_factory=legacy_db)
        assert not [w for w in extras["warnings"] if "could not" in w]

    with legacy_db() as db:
        users = {u.username: u for u in db.query(User).all()}
        assert set(users) == {"alice", "bob", "carol", "dave"}
        alice = users["alice"]
        assert alice.used_traffic == 2048
        assert alice.data_limit == 10737418240
        assert alice.credential_key == "0123456789abcdef0123456789abcdef"
        assert alice.ip_limit == 3
        assert {p.type.value for p in alice.proxies} == {"vless", "trojan"}
        trojan = next(p for p in alice.proxies if p.type.value == "trojan")
        assert [i.tag for i in trojan.excluded_inbounds] == ["Trojan WS"]
        assert users["bob"].status.value == "on_hold"
        assert users["bob"].on_hold_expire_duration == 2592000
        assert users["dave"].status.value == "deleted"
        plans = db.query(NextPlan).filter_by(user_id=alice.id).all()
        assert len(plans) == 2
        assert plans[0].data_limit == 21474836480
        assert plans[0].start_on_first_connect is True

        admins = {a.username: a for a in db.query(Admin).all()}
        assert set(admins) == {"boss", "reseller1", "gone"}
        # bcrypt hash carried: the reseller keeps their Rebecca password
        assert verify_password("reseller-pass", admins["reseller1"].hashed_password)
        assert admins["boss"].is_sudo is True
        assert admins["reseller1"].max_users == 50
        assert admins["reseller1"].traffic_alloc_limit == 107374182400
        assert admins["reseller1"].use_service_limits is True
        # disabled in Rebecca -> expired here (reversible), never active
        assert admins["gone"].expire_at is not None
        # ownership + service assignment landed
        assert alice.admin_id == admins["reseller1"].id
        gold_id = alice.service_id
        assert gold_id is not None
        assert users["bob"].service_id == gold_id
        assert users["carol"].service_id is None
        hosts = db.query(ProxyHost).all()
        assert len(hosts) == 3
        assert sum(1 for h in hosts if h.is_disabled) == 1

    with session_factory() as s:
        services = {svc.name: svc for svc in s.query(ServiceModel).all()}
        assert set(services) == {"gold", "silver"}
        assert services["gold"].id == gold_id
        assert services["gold"].usage_coefficient == 1.5
        assert services["gold"].used_traffic == 12345
        assert s.query(RHostModel).count() == 3
        assert s.query(ServiceHostModel).count() == 4
        links = s.query(ServiceAdminModel).all()
        assert len(links) == 1
        assert links[0].data_limit == 53687091200
        assert links[0].usage_coefficient == 2.0
        assert links[0].used_traffic == 4000


def test_legacy_json_payload(tmp_path, session_factory, legacy_db):
    archive = make_rbbackup(
        tmp_path / "old.rbbackup",
        build_rebecca_db(tmp_path / "database.sqlite3"),
        payload="legacy-json")
    report = restore_service.inspect(
        archive, "rebecca", **_import_kwargs(session_factory, legacy_db))
    assert report.counts["users"] == 4
    assert report.counts["services"] == 2
    assert any("legacy JSON" in s for s in report.steps)


def test_mysql_dump_payload(tmp_path, session_factory, legacy_db):
    """Rebecca on MySQL ships database.sql (mysqldump) instead."""
    dump = tmp_path / "database.sql"
    dump.write_text(
        "-- MySQL dump 10.13\n"
        "CREATE TABLE `users` (`id` int NOT NULL AUTO_INCREMENT,"
        " `username` varchar(34), `status` varchar(32),"
        " `used_traffic` bigint, `data_limit` bigint,"
        " `data_limit_reset_strategy` varchar(32), `expire` int,"
        " `created_at` datetime, PRIMARY KEY (`id`)) ENGINE=InnoDB;\n"
        "INSERT INTO `users` VALUES (1,'mysqluser','active',10,NULL,"
        "'no_reset',NULL,'2026-01-01 00:00:00');\n"
        "CREATE TABLE `admins` (`id` int NOT NULL AUTO_INCREMENT,"
        " `username` varchar(34), `hashed_password` varchar(128),"
        " `role` varchar(32), PRIMARY KEY (`id`)) ENGINE=InnoDB;\n"
        f"INSERT INTO `admins` VALUES (1,'boss','{hash_password('x-pass-123')}','sudo');\n"
        "CREATE TABLE `user_credentials` (`id` int, `user_id` int,"
        " `type` varchar(32), `settings` json) ENGINE=InnoDB;\n"
        "INSERT INTO `user_credentials` VALUES (1,1,'vless',"
        f"'{{\"id\": \"{VLESS_UUID}\"}}');\n")
    manifest = {"format": "rebecca-backup", "version": 1, "scope": "database",
                "created_at": "2026-12-11T00:00:00Z",
                "database": {"url_dialect": "mysql",
                             "source_url_dialect": "mysql",
                             "payload": "database.sql",
                             "payload_type": "mysql-dump",
                             "tables": 3, "rows": 3},
                "paths": []}
    archive = tmp_path / "rebecca-mysql.rbbackup"
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in (("manifest.json", json.dumps(manifest).encode()),
                           ("database.sql", dump.read_bytes())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    report = restore_service.inspect(
        archive, "rebecca", **_import_kwargs(session_factory, legacy_db))
    assert report.counts["users"] == 1
    assert report.counts["admins"] == 1


def test_bad_manifest_version_refused(tmp_path, session_factory, legacy_db):
    archive = tmp_path / "future.rbbackup"
    manifest = {"format": "rebecca-backup", "version": 99, "scope": "database",
                "database": {"payload": "database.sqlite3",
                             "payload_type": "sqlite-file"}, "paths": []}
    with tarfile.open(archive, "w:gz") as tar:
        data = json.dumps(manifest).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(restore_service.RestoreError, match="version"):
        restore_service.inspect(
            archive, "rebecca", **_import_kwargs(session_factory, legacy_db))
