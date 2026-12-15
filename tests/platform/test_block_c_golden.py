"""Block C — C-1 subscription golden-diff harness (R-DP5 / C-guard #1).

Seeds a fixed matrix (one service-less user, one service-managed user)
against a deterministic fake delivery driver and captures the rendered
subscription in every surface the portal produces (raw links, Clash-Meta,
sing-box, page section order). Goldens live in
``tests/platform/golden/block_c_subscriptions.json`` and are regenerated
ONLY with ``ZAGROS_GOLDEN_REGEN=1`` — they were first generated on the
pre-C-1 tree, so any later diff is a render change that must be either
intentional (service ordering) or a regression.

The service-managed user's golden is keyed by the service's host order;
the pure-reorder behaviour is asserted separately in
``test_block_c_render_order.py`` — here the point is that NOTHING ELSE
about the render moves.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="zgcgold-"))
os.environ.setdefault("SQLALCHEMY_DATABASE_URL", f"sqlite:///{_TMP}/legacy.db")
os.environ.setdefault("ZAGROS_DATABASE_URL", f"sqlite:///{_TMP}/platform.db")
os.environ.setdefault("ZAGROS_SECRET_KEY", "golden-test-key-0123456789")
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

GOLDEN_PATH = Path(__file__).parent / "golden" / "block_c_subscriptions.json"
CORE_ID = "goldcore"
TAGS_BY_ACCOUNT: dict[str, list[str]] = {}


def _runtime():
    return _app_warm.app.state.zagros


def _fake_driver():
    from app.cores.base import BaseCoreDriver
    from app.cores.delivery import (
        ArtifactKind,
        DeliveryArtifact,
        DeliveryProfile,
        DeliverySection,
    )
    from app.cores.types import (
        Capability,
        CoreMetadata,
        CoreState,
        CoreStatus,
        HealthStatus,
    )

    class Golden(BaseCoreDriver):
        metadata = CoreMetadata(
            id=CORE_ID, name="Golden Core", protocols=["vless"],
            capabilities={Capability.USER_MANAGEMENT})

        async def start(self): pass
        async def stop(self): pass

        async def status(self):
            return CoreStatus(core_id=CORE_ID, state=CoreState.RUNNING,
                              health=HealthStatus.HEALTHY, core_version="1.0")

        async def get_logs(self, tail=200):
            yield "gold"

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
                sections.append(DeliverySection(
                    protocol="vless", title=f"VLESS {tag}", engine="xray",
                    inbound_tag=tag,
                    artifacts=[DeliveryArtifact(
                        kind=ArtifactKind.LINK, label=tag,
                        content=(f"vless://11111111-2222-3333-4444-555555555555"
                                 f"@{tag}.example.com:443?security=none&type=tcp"
                                 f"#{tag}"))]))
            return DeliveryProfile(core_id=CORE_ID, sections=sections)

    driver = Golden()
    _runtime().core_manager.attach(CORE_ID, driver, enabled=True)
    return driver


def _seed_user(username: str, tags: list[str], service_id: int | None = None) -> int:
    from app.persistence.models import UserCoreAccountModel, UserModel

    sf = _runtime().session_factory
    account_id = f"gold-{username}"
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


def _seed_service(tags_in_order: list[str]) -> int:
    """A service whose rhosts wrap core-host rows for ``tags_in_order``."""
    from app.persistence.models import CoreHostModel
    from app.platform import services as svc

    sf = _runtime().session_factory
    service = svc.create_service(sf, name="goldsvc", description=None,
                                 usage_coefficient=1.0)
    service_id = service["id"]
    members = []
    for sort, tag in enumerate(tags_in_order):
        with sf() as s:
            row = CoreHostModel(core_id=CORE_ID, inbound_tag=tag,
                                remark=f"gold {tag}", address="203.0.113.30",
                                port=443, extras={})
            s.add(row)
            s.commit()
            host_id = row.id
        rhost = svc.bind_rhost(sf, core_id=CORE_ID, core_host_id=host_id)
        members.append((rhost["id"], sort))
    svc.replace_service_hosts(sf, service_id, members)
    return service_id


def _capture(user_id: int) -> dict:
    runtime = _runtime()

    async def _run():
        links = await runtime.portal.build_links(user_id)
        page = await runtime.portal.build_page(user_id)
        return links, page

    links, page = asyncio.run(_run())
    from app.platform.sub_formats import to_clash_meta, to_sing_box

    raw = list(links[0]) if links else []
    captured = {
        "links": raw,
        "clash": to_clash_meta(raw),
        "singbox": to_sing_box(raw),
        "page_titles": [s.title for s in (page.sections if page else [])],
        "page_brand": page.brand if page else None,
        "page_title": page.title if page else None,
    }
    # JSON round-trip: the format renderers return tuples, which JSON
    # stores as lists — normalize so the comparison is apples-to-apples.
    return json.loads(json.dumps(captured, ensure_ascii=False))


def _matrix() -> dict:
    _fake_driver()
    plain_id = _seed_user("goldplain", ["alpha", "beta", "gamma"])
    service_id = _seed_service(["gamma", "alpha"])
    svc_user_id = _seed_user("goldsvcuser", ["alpha", "beta", "gamma"],
                             service_id=service_id)
    return {
        "plain": _capture(plain_id),
        "service": _capture(svc_user_id),
    }


def test_subscription_goldens():
    current = _matrix()
    if os.environ.get("ZAGROS_GOLDEN_REGEN") == "1":
        GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN_PATH.write_text(
            json.dumps(current, indent=2, ensure_ascii=False, sort_keys=True),
            encoding="utf-8")
        return
    assert GOLDEN_PATH.exists(), (
        "golden file missing — generate it on the pre-change tree with "
        "ZAGROS_GOLDEN_REGEN=1")
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert current == golden, (
        "subscription render drifted from the golden matrix — if this is "
        "the intentional C-1 service-ordering change, the PLAIN user must "
        "still match byte-for-byte; regenerate only after reviewing the diff")
