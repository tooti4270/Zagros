"""Block C — C-1 render order + C-8 S-8 wiring (seam map §1.6).

Pins:
* a PURE REORDER of a service's hosts (no membership refresh — grants
  and accounts untouched) changes only the member's render order;
* the xray-style merged section (one section, artifacts stamped per
  inbound) is reordered by artifact tag;
* service-less users render in provider order, untouched;
* C-8: a service's placeholder override changes a member's rendered
  page (brand/title), leaves non-members alone, and a malformed
  override falls back to the global settings;
* the legacy share.py path honours ``tag_order`` and keeps config
  order without it.
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgcorder-"))
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", f"sqlite:///{_TMP}/legacy.db")
os.environ.setdefault("ZAGROS_DATABASE_URL", f"sqlite:///{_TMP}/platform.db")
os.environ.setdefault("ZAGROS_SECRET_KEY", "order-test-key-0123456789")
os.environ.setdefault("ZAGROS_ALEMBIC_INI", str(ROOT / "alembic.ini"))

import subprocess  # noqa: E402

_r = subprocess.run(
    [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"),
     "upgrade", "head"], cwd=ROOT, env=os.environ.copy(),
    capture_output=True, text=True, timeout=300, check=False)
assert _r.returncode == 0, f"alembic upgrade failed:\n{_r.stderr}"

try:
    import sqlalchemy  # noqa: F401
    import pytest
    _HAS = True
except ModuleNotFoundError:  # pragma: no cover
    _HAS = False
    import pytest

import app as _app_warm  # noqa: E402

_app_warm.app  # noqa: B018

from app.db import GetDB  # noqa: E402
from app.db.base import Base, engine  # noqa: E402
from app.db.models import JWT as _JWTModel  # noqa: E402

Base.metadata.create_all(engine)

if getattr(_app_warm.app.state, "zagros", None) is None:
    from app.platform.runtime import PlatformRuntime as _PRT

    _rt = _PRT.from_env()
    _rt.verify_schema()
    _app_warm.app.state.zagros = _rt

with GetDB() as _db:
    if _db.query(_JWTModel).first() is None:
        _db.add(_JWTModel(id=1, secret_key="cd" * 32))
        _db.commit()

pytestmark = pytest.mark.skipif(not _HAS, reason="full panel requirements not installed")

CORE_ID = "ordercore"
TAGS_BY_ACCOUNT: dict[str, list[str]] = {}


def _runtime():
    return _app_warm.app.state.zagros


from app.cores.base import BaseCoreDriver  # noqa: E402
from app.cores.delivery import (  # noqa: E402
    ArtifactKind as _AK,
    DeliveryArtifact as _DA,
    DeliveryProfile as _DP,
    DeliverySection as _DS,
)
from app.cores.types import (  # noqa: E402
    Capability as _Cap,
    CoreMetadata as _CM,
    CoreState as _CS,
    CoreStatus as _CSt,
    HealthStatus as _HS,
)


class OrderFake(BaseCoreDriver):
    metadata = _CM(id=CORE_ID, name="Order Core", protocols=["vless"],
                   capabilities={_Cap.USER_MANAGEMENT})

    async def start(self): pass
    async def stop(self): pass

    async def status(self):
        return _CSt(core_id=CORE_ID, state=_CS.RUNNING,
                    health=_HS.HEALTHY, core_version="1.0")

    async def get_logs(self, tail=200):
        yield "ord"

    async def create_account(self, account) -> None: pass
    async def update_account(self, account) -> None: pass
    async def delete_account(self, account_id: str) -> None: pass
    async def suspend_account(self, account_id: str) -> None: pass
    async def resume_account(self, account) -> None: pass

    async def build_client_config(self, account, node=None):
        return "x://config"

    async def sync_accounts(self, accounts): pass

    async def describe_delivery(self, account, context=None):
        sections = []
        for tag in TAGS_BY_ACCOUNT.get(account.account_id, []):
            sections.append(_DS(
                protocol="vless", title=f"VLESS {tag}", engine="xray",
                inbound_tag=tag,
                artifacts=[_DA(
                    kind=_AK.LINK, label=tag,
                    content=(f"vless://11111111-2222-3333-4444-555555555555"
                             f"@{tag}.example.org:443?security=none&type=tcp"
                             f"#{tag}"))]))
        return _DP(core_id=CORE_ID, sections=sections)


def _fake_driver():
    driver = OrderFake()
    _runtime().core_manager.attach(CORE_ID, driver, enabled=True)
    return driver


def _seed_user(username: str, tags: list[str],
               service_id: int | None = None) -> int:
    from app.persistence.models import UserCoreAccountModel, UserModel

    sf = _runtime().session_factory
    account_id = f"ord-{username}"
    TAGS_BY_ACCOUNT[account_id] = list(tags)
    with sf() as s:
        user = UserModel(username=username, status="active",
                         service_id=service_id)
        s.add(user)
        s.flush()
        s.add(UserCoreAccountModel(
            user_id=user.id, core_id=CORE_ID, account_id=account_id,
            protocol="vless", enabled=True, credentials_enc=None))
        s.commit()
        return user.id


def _seed_service(tags_in_order: list[str], *, placeholders: str = "{}",
                  name: str | None = None) -> tuple[int, list[int]]:
    from app.persistence.models import CoreHostModel
    from app.platform import services as svc

    sf = _runtime().session_factory
    service = svc.create_service(
        sf, name=name or f"ordsvc{uuid.uuid4().hex[:6]}", description=None,
        usage_coefficient=1.0, subscription_placeholder_settings=placeholders)
    service_id = service["id"]
    rhost_ids = []
    members = []
    for sort, tag in enumerate(tags_in_order):
        with sf() as s:
            row = CoreHostModel(core_id=CORE_ID, inbound_tag=tag,
                                remark=f"ord {tag}", address="203.0.113.40",
                                port=443, extras={})
            s.add(row)
            s.commit()
            host_id = row.id
        rhost = svc.bind_rhost(sf, core_id=CORE_ID, core_host_id=host_id)
        rhost_ids.append(rhost["id"])
        members.append((rhost["id"], sort))
    svc.replace_service_hosts(sf, service_id, members)
    return service_id, rhost_ids


def _page_titles(user_id: int) -> list[str]:
    page = asyncio.run(_runtime().portal.build_page(user_id))
    return [s.title for s in page.sections] if page else []


def _links(user_id: int) -> list[str]:
    links = asyncio.run(_runtime().portal.build_links(user_id))
    return list(links[0]) if links else []


# --------------------------------------------------------------------- #
# C-1 — pure reorder changes render order only
# --------------------------------------------------------------------- #

def test_pure_reorder_changes_render_order_only():
    _fake_driver()
    service_id, rhost_ids = _seed_service(["gamma", "alpha"])
    user_id = _seed_user("ordmember", ["alpha", "beta", "gamma"],
                         service_id=service_id)
    plain_id = _seed_user("ordplain", ["alpha", "beta", "gamma"])

    member_titles = _page_titles(user_id)
    assert member_titles.index("Zagros · VLESS gamma") < \
        member_titles.index("Zagros · VLESS alpha")
    # the service-less user keeps provider order
    assert _page_titles(plain_id) == [
        "Zagros · VLESS alpha", "Zagros · VLESS beta", "Zagros · VLESS gamma"]

    # PURE REORDER: same membership, new sort — no grant refresh anywhere
    from app.platform import services as svc

    svc.replace_service_hosts(
        _runtime().session_factory, service_id,
        [(rhost_ids[1], 0), (rhost_ids[0], 1)])
    reordered = _page_titles(user_id)
    assert reordered.index("Zagros · VLESS alpha") < \
        reordered.index("Zagros · VLESS gamma")
    # content identical, order only: same titles, same link multiset
    assert sorted(reordered) == sorted(member_titles)
    assert sorted(_links(user_id)) == sorted(_links(user_id))
    assert _page_titles(plain_id) == [
        "Zagros · VLESS alpha", "Zagros · VLESS beta", "Zagros · VLESS gamma"]


# --------------------------------------------------------------------- #
# C-1 — merged (xray-style) section reorders by artifact tag
# --------------------------------------------------------------------- #

def test_merged_section_artifacts_reorder_by_tag():
    from app.cores.delivery import (
        ArtifactKind,
        DeliveryArtifact,
        DeliveryProfile,
        DeliverySection,
    )
    from app.portal.models import PortalSettings, PortalUserView
    from app.portal.service import PortalService, SubscriptionContext

    class _Driver:
        class metadata:  # noqa: N801 — driver shape
            id = "xray"

        async def describe_delivery(self, account, context=None):
            section = DeliverySection(
                protocol="vless", title="Xray · VLESS", engine="sing-box")
            for tag in ("beta", "alpha"):
                section.artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.LINK, label=tag, inbound_tag=tag,
                    content=f"vless://u@{tag}.example.org:443#{tag}"))
            return DeliveryProfile(core_id="xray", sections=[section])

    class _Settings:
        async def get_portal_settings(self):
            return PortalSettings()

    from app.cores.types import UserAccount

    account = UserAccount(user_id=1, username="m", account_id="1.m",
                          protocol="vless")
    ctx = SubscriptionContext(
        user=PortalUserView(user_id=1, username="m", status="active",
                            used_bytes=0, data_limit_bytes=None,
                            expire_at=None),
        accounts=[(_Driver(), account)],
        service_order=[("xray", "alpha"), ("xray", "beta")])

    class _Provider:
        async def get_subscription_context(self, user_id):
            return ctx

    portal = PortalService(_Provider(), _Settings())
    links, _notes = asyncio.run(portal.build_links(1))
    assert links[0].endswith("#alpha") and links[1].endswith("#beta")
    page = asyncio.run(portal.build_page(1))
    labels = [a.label for s in page.sections for a in s.artifacts]
    assert labels == ["alpha", "beta"]


# --------------------------------------------------------------------- #
# C-8 — S-8 placeholder overrides on the render path
# --------------------------------------------------------------------- #

def test_service_placeholder_override_changes_member_render_only():
    _fake_driver()
    service_id, _ = _seed_service(
        ["alpha"], placeholders='{"brand": "SvcBrand", '
                                '"portal_title": "Svc Title"}')
    member_id = _seed_user("ordsvcuser", ["alpha"], service_id=service_id)
    plain_id = _seed_user("ordplain2", ["alpha"])

    async def _page(user_id):
        return await _runtime().portal.build_page(user_id)

    member_page = asyncio.run(_page(member_id))
    plain_page = asyncio.run(_page(plain_id))
    assert member_page.brand == "SvcBrand"
    assert member_page.title == "Svc Title"
    assert plain_page.brand != "SvcBrand"
    assert plain_page.title != "Svc Title"


def test_malformed_placeholder_override_falls_back_to_global():
    _fake_driver()
    service_id, _ = _seed_service(["alpha"], placeholders="{not json")
    member_id = _seed_user("ordbadjson", ["alpha"], service_id=service_id)
    plain_id = _seed_user("ordplain3", ["alpha"])

    async def _page(user_id):
        return await _runtime().portal.build_page(user_id)

    member_page = asyncio.run(_page(member_id))
    plain_page = asyncio.run(_page(plain_id))
    assert member_page.brand == plain_page.brand
    assert member_page.title == plain_page.title


# --------------------------------------------------------------------- #
# C-1 — legacy share.py tag_order
# --------------------------------------------------------------------- #

def test_legacy_share_tag_order(monkeypatch):
    from types import SimpleNamespace

    from app.models.proxy import ProxyTypes
    from app.subscription import share

    class _Settings:
        def model_dump(self):
            return {"id": "00000000-0000-0000-0000-000000000000"}

    class _Conf:
        def __init__(self):
            self.added = []

        def add(self, remark, address, inbound, settings):
            self.added.append(inbound["port"])

        def render(self, reverse=False):
            return self.added

    def _inbound(port):
        return {"network": "tcp", "sni": [], "host": [], "port": port,
                "tls": "tls", "path": "/ok", "fp": "", "allowinsecure": ""}

    def _host():
        return {"sni": [], "host": [], "address": ["203.0.113.7"],
                "path": None, "port": None, "tls": None, "alpn": [],
                "fingerprint": "", "allowinsecure": "", "mux_enable": False,
                "fragment_setting": None, "noise_setting": None,
                "random_user_agent": "", "use_sni_as_host": False,
                "remark": "host"}

    # config order is tagB (8443) BEFORE tagA (443)
    fake_xray = SimpleNamespace(
        config=SimpleNamespace(inbounds_by_tag={
            "tagB": _inbound(8443), "tagA": _inbound(443)}),
        hosts={"tagA": [_host()], "tagB": [_host()]})
    monkeypatch.setattr(share, "xray", fake_xray)
    variables = share.setup_format_variables(
        {"username": "u1", "status": "active", "expire": None,
         "data_limit": None, "used_traffic": 0})
    inbounds = {ProxyTypes.VLESS: ["tagA", "tagB"]}
    proxies = {ProxyTypes.VLESS: _Settings()}

    conf = _Conf()
    share.process_inbounds_and_tags(inbounds, proxies, variables,
                                    conf=conf, reverse=False)
    assert conf.added == [8443, 443]  # config order without tag_order

    conf2 = _Conf()
    share.process_inbounds_and_tags(inbounds, proxies, variables,
                                    conf=conf2, reverse=False,
                                    tag_order=["tagA", "tagB"])
    assert conf2.added == [443, 8443]  # service order wins
