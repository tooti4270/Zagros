"""Over-Panel gap programme: design/branding, domains, autoban extras,
watchdog, geo, BBR, speedtest, postgres migration, gaming, anti-spoof."""
import asyncio
import sqlite3

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.persistence.models import Base, SettingModel
from app.platform import overpanel as op


class FakeRuntime:
    def __init__(self, tmp_path):
        engine = create_engine(f"sqlite:///{tmp_path}/t.db")
        Base.metadata.create_all(engine, tables=[SettingModel.__table__])
        self.session_factory = sessionmaker(bind=engine)


@pytest.fixture()
def runtime(tmp_path):
    return FakeRuntime(tmp_path)


# 1. design ------------------------------------------------------------ #

def test_design_disabled_is_byte_identical():
    page = "<html><head></head><body>x</body></html>"
    assert op.inject_design(page, op.SubDesign()) == page


def test_design_injects_banner_brand_footer_and_escapes():
    design = op.SubDesign(enabled=True, brand="Shop<1>", accent_color="#ff0000",
                          banner_text="<b>sale</b>", footer_text="bye",
                          support_url="https://t.me/example")
    html = op.design_preview_html(design)
    assert "zagros-sub-design" in html
    assert "&lt;b&gt;sale&lt;/b&gt;" in html
    assert "Shop&lt;1&gt;" in html
    assert "#ff0000" in html and "bye" in html


def test_design_validation():
    with pytest.raises(Exception):
        op.SubDesign(accent_color="red")
    with pytest.raises(Exception):
        op.SubDesign(support_url="javascript:alert(1)")
    with pytest.raises(Exception):
        op.SubDesign(logo_url="file:///etc/passwd")


def test_reseller_branding_wins_per_field(runtime):
    op.save_design(runtime, op.SubDesign(enabled=True, brand="Main",
                                         banner_text="main banner"))
    op.save_reseller_branding(runtime, 7, op.SubDesign(brand="Reseller"))
    eff = op.effective_design(runtime, 7)
    assert eff.brand == "Reseller"
    assert eff.banner_text == "main banner"  # inherited
    assert op.effective_design(runtime, 99).brand == "Main"
    op.save_reseller_branding(runtime, 7, None)
    assert op.effective_design(runtime, 7).brand == "Main"


# 2. domains ----------------------------------------------------------- #

def test_section_domains(runtime):
    value = op.SectionDomains.model_validate({
        "panel": {"domain": "Panel.Example.com", "port": 8443},
        "subscription": {"domain": "*.example.com"},
        "sales": {"domain": "shop.example.com"},
    })
    op.save_section_domains(runtime, value)
    view = op.section_domains_view(runtime)["sections"]
    assert view["panel"]["url"] == "https://panel.example.com:8443"
    assert view["subscription"]["wildcard"] is True
    assert view["sales"]["url"] == "https://shop.example.com"
    with pytest.raises(Exception):
        op.SectionDomain(domain="https://x.example.com")


def test_ip_cert_command():
    argv = op.ip_cert_command("8.8.8.8", email="a@b.c")
    assert "shortlived" in argv and "8.8.8.8" in argv
    with pytest.raises(ValueError):
        op.ip_cert_command("192.168.1.1")  # not global
    with pytest.raises(ValueError):
        op.ip_cert_command("not-an-ip")


# 3. autoban extras ---------------------------------------------------- #

def test_autoban_extras_whitelist_escalation():
    extras = op.autoban_extras({"whitelist": ["10.0.0.0/8", "bad"],
                                "escalation_multiplier": 3})
    assert extras["whitelist"] == ["10.0.0.0/8"]
    assert op.ip_whitelisted("10.1.2.3", extras["whitelist"])
    assert not op.ip_whitelisted("8.8.8.8", extras["whitelist"])
    assert op.escalated_minutes(15, 0, extras) == 15
    assert op.escalated_minutes(15, 2, extras) == 135
    assert op.escalated_minutes(15, 99, extras) == extras["escalation_max_minutes"]


# 4. watchdog / geo / bbr / speedtest ---------------------------------- #

class FakeStatus:
    def __init__(self, state):
        self.state = state
        self.health = "healthy"


class FakeManager:
    def __init__(self):
        self.states = {"wireguard": "stopped", "amneziawg": "running"}
        self.restarts = []

    def list_cores(self):
        return list(self.states)

    def is_enabled(self, core_id):
        return True

    async def status(self, core_id, fresh=False):
        return FakeStatus(self.states[core_id])

    async def restart_core(self, core_id):
        self.restarts.append(core_id)
        self.states[core_id] = "running"


def test_watchdog_restarts_only_down_enabled(runtime):
    runtime.core_manager = FakeManager()
    result = asyncio.run(op.watchdog_once(runtime, force=True))
    assert [r["core"] for r in result["restarted"]] == ["wireguard"]
    assert runtime.core_manager.restarts == ["wireguard"]
    # second pass: all running, nothing restarted
    result2 = asyncio.run(op.watchdog_once(runtime, force=True))
    assert result2["restarted"] == []


def test_geo_update_with_fetcher(runtime, tmp_path, monkeypatch):
    from app.platform import activity_api
    monkeypatch.setattr(activity_api, "_geo_dir", lambda rt: tmp_path)
    op.save_geo_schedule(runtime, {"enabled": True,
                                   "sources": ["geoip.dat", "geoip-ir.dat"]})
    out = op.geo_update(runtime, fetcher=lambda url: b"x" * 20000)
    assert out["files"]["geoip.dat"]["ok"]
    assert (tmp_path / "geoip-ir.dat").exists()
    assert op.load_geo_schedule(runtime)["last_run_at"]


def test_bbr_toggle_with_fake_sysctl(runtime):
    state = {"net.ipv4.tcp_congestion_control": "cubic",
             "net.core.default_qdisc": "fq_codel",
             "net.ipv4.tcp_available_congestion_control": "cubic bbr"}

    class Proc:
        returncode = 0
        stderr = ""
        def __init__(self, stdout=""):
            self.stdout = stdout

    def run(argv, timeout=10, input_text=None):
        if argv[:2] == ["sysctl", "-n"]:
            return Proc(state[argv[2]])
        if argv[:2] == ["sysctl", "-w"]:
            k, v = argv[2].split("=", 1)
            state[k] = v
            return Proc()
        return Proc()

    out = op.set_bbr(runtime, True, run=run)
    assert out["bbr_active"] and out["default_qdisc"] == "fq"
    out = op.set_bbr(runtime, False, run=run)
    assert not out["bbr_active"]


def test_speedtest_and_ping_math():
    def fetcher(url, data):
        return 25_000_000 if data is None else 0
    out = op.speedtest(fetcher=fetcher)
    assert out["download_mbps"] > 0 and out["method"] == "cloudflare-speed-edge"
    bad = op.tcp_ping("127.0.0.1", 1, tries=2, timeout=0.2)
    assert bad["reachable"] is False


# 6. database migration ------------------------------------------------ #

def test_migrate_sqlite_to_sqlite_verified(tmp_path):
    src = tmp_path / "src.db"
    con = sqlite3.connect(src)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    con.executemany("INSERT INTO users VALUES (?,?)", [(1, "a"), (2, "b")])
    con.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, val TEXT)")
    con.execute("INSERT INTO settings VALUES ('k','v')")
    con.commit(); con.close()
    out = op.migrate_database(f"sqlite:///{src}",
                              f"sqlite:///{tmp_path}/dst.db", confirm=True)
    assert out["verified"] and out["total_rows"] == 3
    with pytest.raises(ValueError):
        op.migrate_database(f"sqlite:///{src}",
                            f"sqlite:///{tmp_path}/dst.db", confirm=True)


# 7. gaming ------------------------------------------------------------ #

def test_gaming_save_and_verdict(runtime):
    op.save_gaming(runtime, {"servers": [
        {"name": "NL", "host": "127.0.0.1", "port": 9,
         "protocol": "amneziawg"}]})
    out = op.gaming_test(runtime)
    assert out["results"][0]["name"] == "NL"
    assert out["results"][0]["verdict_fa"]
    with pytest.raises(Exception):
        op.GamingServer(name="x", host="https://bad.example")


# 9. anti-spoof -------------------------------------------------------- #

def test_antispoof_default_off_and_ruleset(runtime):
    assert op.load_antispoof(runtime)["enabled"] is False
    rules = op.antispoof_ruleset(
        {"ipv4": ["8.8.4.4", "127.0.0.1"], "ipv6": ["::1"]})
    assert "zagros_antispoof" in rules
    assert "ip saddr != @local_v4" in rules
    assert "10.0.0.0/8" in rules  # tunnel/private forward sources allowed


def test_antispoof_enable_disable_with_fake_nft(runtime, monkeypatch):
    monkeypatch.setattr(op.shutil, "which", lambda _: "/usr/sbin/nft")
    calls = []

    class Proc:
        returncode = 0
        stdout = "table inet zagros_antispoof { counter packets 0 bytes 0 drop }"
        stderr = ""

    def run(argv, timeout=10, input_text=None):
        calls.append((argv, input_text))
        return Proc()

    out = op.set_antispoof(runtime, True, run=run)
    assert out["enabled"] is True
    assert any(c[1] and "zagros_antispoof" in c[1] for c in calls)
    out = op.set_antispoof(runtime, False, run=run)
    assert out["enabled"] is False
