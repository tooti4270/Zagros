"""Shared fake backends for multi-core scenario & conformance tests.

Each fake implements exactly the backend Protocol of its driver and records
calls — the same pattern the per-driver unit tests use, consolidated here so
cross-core scenario tests can focus on behaviour, not plumbing.
"""
from __future__ import annotations

import time
from typing import Any

from app.cores.drivers.openvpn.mgmt import StatusClient, parse_status3
from app.cores.drivers.wireguard import parse_wg_dump
from app.cores.drivers.xray.backend import XrayUsageStat  # noqa: F401  (re-export)
from app.cores.exceptions import CoreError
from app.cores.types import CoreMetrics


# ---------------------------------------------------------------------- #
# xray                                                                   #
# ---------------------------------------------------------------------- #

class FakeXrayBackend:
    INBOUND = {"VLESS_TCP": {"protocol": "vless", "network": "tcp", "tls": "none",
                             "header_type": "", "port": 443}}

    def __init__(self, stats: list | None = None, online: list | None = None):
        self._stats = stats if stats is not None else []
        self._online = online if online is not None else []
        self.added: list[tuple] = []
        self.removed: list[tuple] = []
        self.running = True

    def start(self): self.running = True
    def stop(self): self.running = False
    def restart(self): pass
    def is_running(self): return self.running
    def version(self): return "1.8.23"
    def metrics(self): return CoreMetrics()
    def logs(self, tail: int = 200): return []
    def inbounds(self): return dict(self.INBOUND)
    def host_options(self, tag: str): return []
    def add_user(self, tag, protocol, email, settings): self.added.append((tag, protocol, email, settings))
    def remove_user(self, tag, email): self.removed.append((tag, email))
    def usage(self, reset: bool = False): return list(self._stats)
    def online_accounts(self): return list(self._online)
    def set_routing_rules(self, rules): pass
    def set_outbounds(self, outbounds): pass
    def ensure_listener(self, protocol, port): pass


# ---------------------------------------------------------------------- #
# sing-box                                                               #
# ---------------------------------------------------------------------- #

class FakeSingBoxBackend:
    def __init__(self, running: bool = True):
        self.configs: list[dict] = []
        self.running = running
        self.restarts = 0

    def apply_config(self, config: dict[str, Any]) -> None:
        self.configs.append(config)
    def start(self): self.running = True
    def stop(self): self.running = False
    def restart(self): self.restarts += 1
    def is_running(self): return self.running
    def version(self): return "1.11.4"
    def metrics(self): return CoreMetrics()
    def logs(self, tail: int = 200): return []


class FakeV2RayStats:
    """Feeds cumulative {user: (up, down)} like the v2ray StatsService."""

    def __init__(self, counters: dict[str, tuple[int, int]] | None = None):
        self.counters = counters or {}

    def query_user_counters(self) -> dict[str, tuple[int, int]]:
        return dict(self.counters)


# ---------------------------------------------------------------------- #
# openvpn                                                                #
# ---------------------------------------------------------------------- #

# Real self-signed test CA (openssl req -x509, CN=Zagros Test CA) — the
# driver's describe_delivery derives the CA fingerprint from real DER, so a
# fake "CA" blob is no longer a valid fixture.
TEST_CA_CRT = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDEzCCAfugAwIBAgIUYULfBbJOkPLeIiRrEi/j0GbsGPQwDQYJKoZIhvcNAQEL\n"
    "BQAwGTEXMBUGA1UEAwwOWmFncm9zIFRlc3QgQ0EwHhcNMjYwODA3MjI0MTEyWhcN\n"
    "MzYwODA0MjI0MTEyWjAZMRcwFQYDVQQDDA5aYWdyb3MgVGVzdCBDQTCCASIwDQYJ\n"
    "KoZIhvcNAQEBBQADggEPADCCAQoCggEBAMULa8BLxMw6vshNPbA+nCTqn48JEE8s\n"
    "ercHIrEOelKYb4WZjH2bAZmCCIIOwaOLuZkoizrTr1yJwSqABLIDaO1l35B5R8vP\n"
    "VCUouYoxR/2LK1xedhlNo/LHsOxhiyA3AxuLDwVD5Id9Xw0ajsYdBPUq4/Etvryz\n"
    "4OLM4FPFb2u34wL4GJVLDB2msVTyP3BECmABqoAzhVXqFAfPVfy1G8MMtjladVbX\n"
    "1CI5nyTwZcBxunyBYBDf6GdUT1cdoCmQmonmCAsNQ7/Qfi6HxWOrR/+WV82wNRNP\n"
    "ohc0I7jqPe7HXNr3DaP/b9CKEBCql6pFW/XztSUHq4AO+FjqSdcTousCAwEAAaNT\n"
    "MFEwHQYDVR0OBBYEFJBIR37iqVOenMiHlSV2iVNfsf88MB8GA1UdIwQYMBaAFJBI\n"
    "R37iqVOenMiHlSV2iVNfsf88MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL\n"
    "BQADggEBACCSXd+9Yo1SBCUG/KU+7ucO/PZ/9muobdla/zFNdLWDBKfDNkEwOod/\n"
    "AJIdbsG9EPSxn/SYbW5uhRySGdsy2YmktIRTdIuIuW2joJ3Wh5CXGqihmTJC7gl6\n"
    "kEAguDybf264JO9HCVrVIsT6goLXwm2NxDxRecF0yeJB7cq780ltzWjeLEDl9sI9\n"
    "KdHOwXNWMaE1w8NZZia0IjeIgY2nH9SmUcBAbmc+Jp5W2ctV0joS2aKYARlQcMhK\n"
    "fJ8oeYSSG2O71SKCY6vZFHmAWiSUAcU0kyiVK49y375aPs1gq27N0k+4Wszx+SPh\n"
    "zaJ2oIKBQtMHmV5zCJHbgwTCIgUQXBA=\n"
    "-----END CERTIFICATE-----\n"
)


class FakeOpenVPNBackend:
    """Multi-listener fake: mirrors LocalOpenVPNBackend's
    configure() contract — one server.conf + hook per tag."""

    def __init__(self, status_text: str = ""):
        self.status_text = status_text
        self.killed: list[str] = []
        self.auth_handler = None
        self.running = True
        self.disconnects: list = []
        self.configs: dict[str, str] = {}
        self.hooks: dict[str, str] = {}
        self.mgmt_ports: dict[str, int] = {}
        self.configure_calls = 0

    def disconnect_log_path(self, tag: str) -> str:
        return f"/wd/listeners/{tag}/disconnect-log.jsonl"

    def configure(self, specs: list[dict[str, Any]]) -> None:
        self.configure_calls += 1
        self.configs = {str(s["tag"]): str(s["server_conf"]) for s in specs}
        self.hooks = {str(s["tag"]): str(s["hook_script"]) for s in specs}
        self.mgmt_ports = {str(s["tag"]): int(s["mgmt_port"]) for s in specs}

    @property
    def config(self) -> str:
        """Convenience single-listener view (legacy assertions)."""
        return next(iter(self.configs.values()), "")

    def start(self): self.running = True
    def stop(self): self.running = False
    def restart(self): self.running = True
    def is_running(self): return self.running
    def version(self): return "2.6.10"
    def metrics(self): return CoreMetrics()
    def logs(self, tail: int = 200): return []
    def management_alive(self): return True
    def install_packages(self): return "ok"
    def command(self, cmd, timeout=30.0, *, tag=None): return ""

    def ensure_pki(self) -> dict[str, str]:
        return {"ca_crt": TEST_CA_CRT,
                "tls_crypt": "TLS-KEY"}
    def set_auth_handler(self, handler) -> None: self.auth_handler = handler
    def status_clients(self) -> list[StatusClient]: return parse_status3(self.status_text)
    def kill_client(self, common_name: str) -> bool:
        self.killed.append(common_name)
        return True
    def read_disconnect_log(self) -> list:
        out, self.disconnects = self.disconnects, []
        return out


# ---------------------------------------------------------------------- #
# wireguard                                                              #
# ---------------------------------------------------------------------- #

class FakeWireGuardBackend:
    def __init__(self, dump_text: str = "", server_pub: str = "SRVPUB" + "S" * 37 + "="):
        self.dump_text = dump_text
        self.server_pub = server_pub
        self.synced: list[str] = []
        self.running = True
        self._counter = 0

    def is_installed(self): return True
    def install_packages(self): return "ok"
    def ensure_server_keys(self): return ("SRVPRIV", self.server_pub)

    def generate_keypair(self):
        self._counter += 1
        return (f"priv-{self._counter}", ("%02d" % self._counter).ljust(43, "K") + "=")

    def generate_preshared(self): return "P" * 43 + "="

    def public_from_private(self, private):
        from app.cores.drivers.wireguard.backend import public_from_private_pure
        return public_from_private_pure(private)

    def write_server_private_key(self, private):
        self.server_private_written = private

    def up(self, config_text: str):
        self.synced.append(config_text)
        self.running = True
    def sync(self, config_text: str): self.synced.append(config_text)
    def down(self): self.running = False
    def is_running(self): return self.running
    def dump(self): return parse_wg_dump(self.dump_text)
    def version(self): return "v1.0.20210914"
    def logs(self, tail: int = 200): return []
    def metrics(self): return CoreMetrics()


def wg_dump(server_pub: str, peers: list[tuple[str, str | None, int, int, int]]) -> str:
    """Build `wg show all dump` text: (pubkey, endpoint, handshake_age_s, rx, tx)."""
    now = int(time.time())
    lines = [f"mzwg0\tSRVPRIV\t{server_pub}\t51820\toff"]
    for key, endpoint, age, rx, tx in peers:
        hs = now - age if age >= 0 else 0
        lines.append(f"mzwg0\t{key}\t(none)\t{endpoint or '(none)'}\t10.66.66.2/32\t{hs}\t{rx}\t{tx}\t0")
    return "\n".join(lines) + "\n"


class FailingBackend(FakeXrayBackend):
    """Backend whose user ops always fail — for fan-out isolation tests."""

    def __init__(self, exc: Exception | None = None):
        super().__init__()
        self.exc = exc or CoreError("simulated backend outage")

    def add_user(self, tag, protocol, email, settings):
        raise self.exc

    def remove_user(self, tag, email):
        raise self.exc


# ---------------------------------------------------------------------- #
# ssh                                                                    #
# ---------------------------------------------------------------------- #

class FakeSSHBackend:
    def __init__(self, sshd: bool = True):
        self._sessions: list = []
        self._sshd = sshd
        self.users: dict[str, str] = {}
        self.locked: set[str] = set()
        self.deleted: list[str] = []
        self.killed: list[str] = []

    def user_exists(self, username): return username in self.users
    def create_user(self, username, password, shell, create_home): self.users[username] = password
    def set_password(self, username, password): self.users[username] = password
    def lock_user(self, username): self.locked.add(username)
    def unlock_user(self, username): self.locked.discard(username)
    def delete_user(self, username):
        self.users.pop(username, None); self.deleted.append(username)
    def sessions(self): return list(self._sessions)
    def kill_sessions(self, username):
        before = len(self._sessions)
        self._sessions = [s for s in self._sessions if s.user != username]
        self.killed.append(username)
        return before - len(self._sessions)
    # mirrors LocalSystemSSHBackend.ensure_service's contract: start() must
    # fail loudly (CoreError) when sshd is down instead of reporting RUNNING
    def ensure_service(self):
        if not self._sshd:
            raise CoreError("sshd is not running and could not be started — "
                            "enable the system ssh service")
        return "fake (already running)"
    def sshd_running(self): return self._sshd
    def logs(self, tail: int = 200): return []
    def install_packages(self): return "installed"


# ---------------------------------------------------------------------- #
# softether                                                              #
# ---------------------------------------------------------------------- #

class FakeSEBackend:
    def __init__(self):
        self.users: dict[str, str] = {}
        self.expires: dict[str, str | None] = {}
        self.stats: dict[str, tuple[int, int]] = {}
        self.sessions: list = []
        self.disconnected: list[str] = []
        self._reachable = True

    def reachable(self): return self._reachable
    def user_create(self, username, note=""): self.users.setdefault(username, "")
    def user_delete(self, username): self.users.pop(username, None)
    def user_password_set(self, username, password): self.users[username] = password
    def user_expires_set(self, username, expires): self.expires[username] = expires
    def suspend_user(self, username): self.expires[username] = "2000/01/01 00:00:00"
    def user_get(self, username):
        if username not in self.users:
            raise CoreError("no such user")
        from app.cores.drivers.softether.setool import UserStatistics
        inc, out = self.stats.get(username, (0, 0))
        return UserStatistics(username=username, incoming_bytes=inc, outgoing_bytes=out)
    def user_list(self): return sorted(self.users)
    def session_list(self): return list(self.sessions)
    def session_disconnect(self, session_name):
        self.disconnected.append(session_name)
        self.sessions = [s for s in self.sessions if s.session_name != session_name]
    def ipsec_psk(self): return None
    def secure_nat_ensure(self): self.secure_nat = True
    def ipsec_get(self):
        from app.cores.drivers.softether.setool import IPsecServices
        return getattr(self, "_ipsec", IPsecServices(
            l2tp=False, l2tp_raw=False, etherip=False, psk="", default_hub="DEFAULT"))
    def ipsec_services_set(self, *, l2tp, l2tp_raw, etherip, psk, default_hub):
        from app.cores.drivers.softether.setool import IPsecServices
        self._ipsec = IPsecServices(l2tp=l2tp, l2tp_raw=l2tp_raw,
                                    etherip=etherip, psk=psk,
                                    default_hub=default_hub)

# ---------------------------------------------------------------------- #
# independent PPTP / ACCEL-PPP                                           #
# ---------------------------------------------------------------------- #

class FakePptpBackend:
    def __init__(self, work_dir: str):
        import os
        self.work_dir = work_dir
        self.accounting_path = os.path.join(work_dir, "accounting.sqlite3")
        self.generation_path = os.path.join(work_dir, "generation")
        self.chap_path = os.path.join(work_dir, "chap-secrets")
        self.hook_path = os.path.join(work_dir, "accounting-hook.py")
        self.running = False
        self.configured = None
        self.killed = []

    def validate_subnet(self, subnet): return []
    def verify_installation(self): return None
    def ensure_management_secret(self): return "fake-management-secret"
    def configure(self, config, chap, hook): self.configured = (config, chap, hook)
    def reload(self): return None
    def is_running(self): return self.running
    def start(self, **kwargs): self.running = True
    def stop(self): self.running = False
    def purge(self): self.running = False
    def version(self): return "1.14.0"
    def sessions(self): return []
    def metrics(self):
        from app.cores.types import CoreMetrics
        return CoreMetrics()
    def logs(self, tail=200): return []
    def terminate_account(self, account_id): self.killed.append(account_id)


# ---------------------------------------------------------------------- #
# IPsec family / strongSwan (IKEv2 + GRE)                                #
# ---------------------------------------------------------------------- #

class FakeStrongSwanBackend:
    def __init__(self, work_dir: str):
        self.work_dir = work_dir
        self.running = False
        self.configured = None
        self.killed = []
        self.pki = {"ca_crt": "CA", "server_crt": "SRV", "server_key": "KEY",
                    "ca_key": "CAKEY"}

    def install_packages(self): return "installed"
    def verify_installation(self): return None
    def ensure_pki(self, server_id): return {"ca_crt": "CA", "server_crt": "SRV"}
    def read_pki(self): return dict(self.pki)
    def store_pki(self, material):
        self.pki.update(material)
        return sorted(material)
    def configure(self, conf, material): self.configured = (conf, material)
    def load_config(self): return None
    def start(self): self.running = True
    def stop(self): self.running = False
    def purge(self): self.running = False
    def is_running(self): return self.running
    def version(self): return "5.9.14"
    def metrics(self):
        from app.cores.types import CoreMetrics
        return CoreMetrics()
    def logs(self, tail=200): return []
    def list_sessions(self): return []
    def terminate_account(self, account_id): self.killed.append(account_id)
    def ensure_gre_tunnel(self, spec): return None
    def remove_gre_tunnel(self, tag): return None
    def gre_counters(self, tag): return None
    def gre_is_up(self, tag): return False


# ---------------------------------------------------------------------- #
# OpenConnect / ocserv                                                   #
# ---------------------------------------------------------------------- #

class FakeOpenConnectBackend:
    def __init__(self, work_dir: str):
        import os
        self.work_dir = work_dir
        self.passwd_path = os.path.join(work_dir, "ocpasswd")
        self.socket_path = os.path.join(work_dir, "ocserv.sock")
        self.occtl_socket_path = os.path.join(work_dir, "occtl.sock")
        self.pid_path = os.path.join(work_dir, "ocserv.pid")
        self.hook_path = os.path.join(work_dir, "disconnect-hook.py")
        self.accounting_path = os.path.join(work_dir, "accounting.sqlite3")
        self.running = False
        self.configured = None
        self.disconnected = []

    def install_packages(self): return "installed"
    def verify_installation(self): return None
    def ensure_server_cert(self, server_id):
        return {"cert_path": "/srv/server.crt", "key_path": "/srv/server.key"}
    def hash_password(self, password): return "$6$fakesalt$" + password[::-1]
    def configure(self, config, passwd, hook): self.configured = (config, passwd, hook)
    def start(self): self.running = True
    def stop(self): self.running = False
    def purge(self): self.running = False
    def is_running(self): return self.running
    def version(self): return "1.3.0"
    def metrics(self):
        from app.cores.types import CoreMetrics
        return CoreMetrics()
    def logs(self, tail=200): return []
    def sessions(self): return []
    def disconnect_account(self, account_id): self.disconnected.append(account_id)


# ---------------------------------------------------------------------- #
# mtproto (f-release-fix: v1.1.1 contract wiring)                        #
# ---------------------------------------------------------------------- #
class FakeMtprotoBackend:
    """In-memory stand-in for the vendored mtprotoproxy runtime."""

    def __init__(self, work_dir: str = "/tmp/fake-mtproto") -> None:
        self.work_dir = work_dir
        self.running = False
        self.generation = 0
        self.accounts: dict[str, dict[str, Any]] = {}
        self.metrics_text = ""

    # layout
    def _ensure_dir(self) -> None:
        import os
        os.makedirs(self.work_dir, exist_ok=True)

    # accounts
    def accounts_on_disk(self) -> dict[str, dict[str, Any]]:
        return dict(self.accounts)

    def save_accounts(self, accounts: dict[str, dict[str, Any]]) -> None:
        self.accounts = dict(accounts)

    # config + lifecycle
    def write_config(self, inbounds, accounts) -> str:
        self.generation += 1
        self.metrics_text = "\n".join(
            f'mtprotoproxy_user_octets{{user="{aid}"}} {1000 * (i + 1)}\n'
            f'mtprotoproxy_user_connects_curr{{user="{aid}"}} 1'
            for i, aid in enumerate(sorted(self.accounts)))
        return "fake mtproto config"

    def bump_generation(self) -> int:
        self.generation += 1
        return self.generation

    def start(self) -> None:
        self.running = True

    def stop(self) -> None:
        self.running = False

    def is_running(self) -> bool:
        return self.running

    def reload(self) -> None:
        self.running = True

    def logs(self, tail: int = 200) -> list:
        return ["[fake-mtproto] proxy started"]

    def fetch_prometheus_metrics(self) -> str:
        return self.metrics_text

    def _client_modes(self, inbound) -> tuple:
        return ({"classic", "secure", "tls"}, "www.google.com")


# ---------------------------------------------------------------------- #
# mieru / trusttunnel (cores expansion: managed-daemon cores)
# ---------------------------------------------------------------------- #
class _FakeDaemonBackend:
    """Shared in-memory store/lifecycle for the mieru + TT fakes."""

    def __init__(self, work_dir: str = "/tmp/fake-daemon") -> None:
        self.work_dir = work_dir
        self.running = False
        self.accounts: dict[str, dict[str, Any]] = {}
        self.rendered: Any = None
        self.cert = b"fake-cert-der"

    def _ensure_dir(self) -> None:
        import os
        os.makedirs(self.work_dir, exist_ok=True)

    def accounts_on_disk(self):
        return dict(self.accounts)

    def save_accounts(self, accounts) -> None:
        self.accounts = dict(accounts)

    def write_config(self, inbounds, accounts):
        self.rendered = (list(inbounds), list(accounts))
        return self.rendered

    def start(self) -> None:
        self.running = True

    def stop(self) -> None:
        self.running = False

    def is_running(self) -> bool:
        return self.running

    def reload(self) -> None:
        self.running = True

    def logs(self, tail: int = 200) -> list:
        return ["[fake-daemon] started"]

    def version(self):
        return None


class FakeMieruBackend(_FakeDaemonBackend):
    def __init__(self, work_dir: str = "/tmp/fake-mieru") -> None:
        super().__init__(work_dir)
        self.metrics: dict[str, tuple[int, int]] = {}

    def fetch_metrics(self, tag):
        return dict(self.metrics)


class FakeTelemtBackend(_FakeDaemonBackend):
    """In-memory telemt stand-in: metrics text + live-cut recording."""

    def __init__(self, work_dir: str = "/tmp/fake-telemt") -> None:
        super().__init__(work_dir)
        self.metrics_text = ""
        self.disabled: list[str] = []
        self.enabled_calls: list[str] = []
        self.cert_reloads = 0

    def write_config(self, inbounds, accounts):
        self.rendered = (list(inbounds), list(accounts))
        self.metrics_text = "\n".join(
            f'telemt_user_octets_from_client_total{{user="{a["account_id"]}"}} {1000 * (i + 1)}\n'
            f'telemt_user_octets_to_client_total{{user="{a["account_id"]}"}} {2000 * (i + 1)}\n'
            f'telemt_user_connections_current{{user="{a["account_id"]}"}} 1'
            for i, a in enumerate(accounts))
        return self.rendered

    def disable_user(self, account_id):
        self.disabled.append(account_id)

    def enable_user(self, account_id):
        self.enabled_calls.append(account_id)

    def maybe_reload_certs(self):
        self.cert_reloads += 1

    def fetch_metrics(self):
        return self.metrics_text

class FakeTrustTunnelBackend(_FakeDaemonBackend):
    def __init__(self, work_dir: str = "/tmp/fake-trusttunnel") -> None:
        super().__init__(work_dir)
        self.clients: dict[str, tuple[int, int]] = {}
        self.sessions: dict[str, int] = {}

    def ensure_cert(self, tag, hostname):
        return self.cert

    def cert_der(self, tag):
        return self.cert

    def fetch_clients(self, tag):
        return dict(self.clients), dict(self.sessions)


# ---------------------------------------------------------------------- #
# webproxy / GOST v3                                                     #
# ---------------------------------------------------------------------- #
class FakeGostBackend:
    """In-memory stand-in for the GOST API daemon.

    Materialises the driver's desired object set via the REAL
    ``build_desired`` renderer and keeps per-quota cumulative counters
    the tests can advance with :meth:`add_traffic` — the same shape the
    live daemon's quota status reports.
    """

    def __init__(self, work_dir: str = "/tmp/fake-gost") -> None:
        self.work_dir = work_dir
        self.running = False
        self.state: dict[str, Any] = {}
        self.objects: dict[str, dict[str, dict[str, Any]]] = {
            "services": {}, "authers": {}, "quotas": {}}
        self.quota_used: dict[str, int] = {}
        self.applied: list = []

    def _ensure_dir(self) -> None:
        import os
        os.makedirs(self.work_dir, exist_ok=True)

    # state store
    def state_on_disk(self):
        import copy
        return copy.deepcopy(self.state)

    def save_state(self, state) -> None:
        import copy
        self.state = copy.deepcopy(state)

    # lifecycle
    def install_binary(self, version=None):
        return "v3.3.3"

    def version(self):
        return "3.3.3"

    def start(self) -> None:
        self.running = True

    def stop(self) -> None:
        self.running = False

    def is_running(self) -> bool:
        return self.running

    def logs(self, tail: int = 200) -> list:
        return ["[fake-gost] api listening"]

    # reconcile + counters
    def apply(self, inbounds, state) -> None:
        from app.cores.drivers.webproxy.backend import build_desired

        desired = build_desired(inbounds, state, self.work_dir)
        self.applied.append(desired)
        for kind in ("quotas", "authers", "services"):
            self.objects[kind] = dict(desired[kind])
        for name in list(self.quota_used):
            if name not in self.objects["quotas"]:
                self.quota_used.pop(name)
        for name in self.objects["quotas"]:
            self.quota_used.setdefault(name, 0)

    def counters(self):
        if not self.running:
            return {}
        return dict(self.quota_used)

    # test helper: advance one account's in/out quota counters
    def add_traffic(self, account_id: str, tag: str, up: int, down: int) -> None:
        from app.cores.drivers.webproxy.backend import quota_name

        for kind, amount in (("i", up), ("o", down), ("t", up + down)):
            name = quota_name(kind, tag, account_id)
            if name in self.quota_used:
                self.quota_used[name] += amount


# ---------------------------------------------------------------------- #
# veilway / Veilway node                                                 #
# ---------------------------------------------------------------------- #
class FakeVeilwayBackend:
    """In-memory stand-in for the Veilway node + control API.

    Materialises the driver's rendered node document via the REAL
    ``render_node_config`` and keeps per-user lifetime counters the
    tests can advance — the same shape ``GET /v1/users`` reports.
    """

    def __init__(self, work_dir: str = "/tmp/fake-veilway") -> None:
        import copy
        self._copy = copy
        self.work_dir = work_dir
        self.running = False
        self.state: dict[str, Any] = {}
        self.config: dict[str, Any] | None = None
        self.usage: dict[str, tuple[int, int]] = {}
        self.session_rows: list[dict[str, Any]] = []

    def _ensure_dir(self) -> None:
        import os
        os.makedirs(self.work_dir, exist_ok=True)

    def state_on_disk(self):
        return self._copy.deepcopy(self.state)

    def save_state(self, state) -> None:
        self.state = self._copy.deepcopy(state)

    def install_binary(self, version=None):
        return "v0.3.23-alpha"

    def version(self):
        return "0.3.23"

    def decoy_origin(self):
        return "http://127.0.0.1:18099"

    def write_config_file(self, config) -> None:
        self.config = self._copy.deepcopy(config)

    def apply_config(self, config) -> None:
        self.config = self._copy.deepcopy(config)
        names = {u["name"] for u in config.get("users") or []}
        for name in list(self.usage):
            if name not in names:
                self.usage.pop(name)
        for name in names:
            self.usage.setdefault(name, (0, 0))

    def start(self) -> None:
        self.running = True

    def stop(self) -> None:
        self.running = False

    def is_running(self) -> bool:
        return self.running

    def logs(self, tail: int = 200) -> list:
        return ["[fake-veilway] node listening"]

    def users_usage(self):
        return dict(self.usage)

    def sessions(self):
        return list(self.session_rows)

    def inbound_info(self):
        return {}

    def tls_pin(self, tag):
        return "ZmFrZS1waW4tdmFsdWUtZm9yLXRlc3RzLW9ubHk="


# ---------------------------------------------------------------------- #
# hysteria2-apernet (standalone apernet daemon)
# ---------------------------------------------------------------------- #
class FakeHysteria2ApernetBackend:
    """In-memory stand-in for the apernet daemon set.

    Materialises identity the way the real backend's reconcile does
    (obfs password / stats secret minted per inbound) and keeps
    per-(inbound, account) cumulative counters + online counts the
    tests can advance — the same shape the Traffic Stats API reports.
    Kicks are recorded so suspend-without-restart is assertable.
    """

    def __init__(self, work_dir: str = "/tmp/fake-hy2-apernet") -> None:
        import copy
        self._copy = copy
        self.work_dir = work_dir
        self.running = False
        self.state: dict[str, Any] = {}
        self.traffic: dict[str, dict[str, tuple[int, int]]] = {}
        self.online: dict[str, dict[str, int]] = {}
        self.kicks: list[tuple[str, list[str]]] = []
        self.reconciled: list = []
        self._ips: dict[str, str] = {}

    def _ensure_dir(self) -> None:
        import os
        os.makedirs(self.work_dir, exist_ok=True)

    def state_on_disk(self):
        return self._copy.deepcopy(self.state)

    def save_state(self, state) -> None:
        self.state = self._copy.deepcopy(state)

    def install_binary(self, version=None):
        return "app/v2.14.0"

    def version(self):
        return "2.14.0"

    def reconcile(self, inbounds, state):
        self.reconciled.append([dict(ib) for ib in inbounds])
        state.setdefault("auth_token", "fake-auth-token")
        for ib in inbounds:
            identity = state.setdefault("inbounds", {}).setdefault(
                ib["tag"], {})
            identity.setdefault("stats_secret", "fake-stats-secret")
            if ib.get("obfs_mode") == "salamander":
                identity.setdefault("obfs_password", "fake-obfs-password")
        self.running = bool(inbounds)
        self.save_state(state)
        return state

    def start(self, inbounds, state):
        return self.reconcile(inbounds, state)

    def stop(self) -> None:
        self.running = False

    def is_running(self) -> bool:
        return self.running

    def logs(self, tail: int = 200) -> list:
        return ["[fake-hy2-apernet] server up and running"]

    def fetch_traffic(self, tag):
        return dict(self.traffic.get(tag) or {})

    def fetch_online(self, tag):
        return dict(self.online.get(tag) or {})

    def kick(self, tag, account_ids) -> None:
        self.kicks.append((tag, list(account_ids)))
        for account_id in account_ids:
            if tag in self.online:
                self.online[tag].pop(account_id, None)

    def last_auth_ip(self, account_id):
        return self._ips.get(account_id)
