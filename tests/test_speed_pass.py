"""Speed pass (cores73): gzip exclusions, core-status probe cache,
batched service payloads. Behaviour must be identical — only faster."""
import asyncio
import gzip
import time
import types

import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.testclient import TestClient

from app.cores.manager import CoreManager
from app.cores.types import CoreState, CoreStatus, HealthStatus
from app.utils.http_gzip import PanelGZipMiddleware


# --------------------------------------------------------------------- #
# gzip
# --------------------------------------------------------------------- #

def _client():
    app = FastAPI()
    app.add_middleware(PanelGZipMiddleware)

    @app.get("/big")
    def big():
        return JSONResponse({"x": "y" * 5000})

    @app.get("/small")
    def small():
        return JSONResponse({"x": 1})

    @app.get("/node-bootstrap/{token}/agent-image.tar.gz")
    def image(token: str):
        return Response(content=b"z" * 5000,
                        media_type="application/octet-stream")

    @app.get("/archive")
    def archive():
        return Response(content=b"z" * 5000, media_type="application/zip")

    @app.get("/text")
    def text():
        return PlainTextResponse("hello " * 1000)

    return TestClient(app)


def test_gzip_compresses_json_and_text():
    c = _client()
    r = c.get("/big", headers={"Accept-Encoding": "gzip"})
    assert r.headers.get("content-encoding") == "gzip"
    assert r.json() == {"x": "y" * 5000}
    r = c.get("/text", headers={"Accept-Encoding": "gzip"})
    assert r.headers.get("content-encoding") == "gzip"


def test_gzip_skips_small_binary_and_bootstrap():
    c = _client()
    for path in ("/small", "/archive",
                 "/node-bootstrap/tok/agent-image.tar.gz"):
        r = c.get(path, headers={"Accept-Encoding": "gzip"})
        assert r.headers.get("content-encoding") is None, path
    # no Accept-Encoding -> identity
    r = c.get("/big", headers={"Accept-Encoding": "identity"})
    assert r.headers.get("content-encoding") is None


# --------------------------------------------------------------------- #
# core status cache
# --------------------------------------------------------------------- #

class _Store:
    async def load(self):
        return {}

    async def save_state(self, *a, **k):
        pass

    async def remove(self, *a, **k):
        pass


def _manager(probe_delay=0.0):
    calls = {"n": 0}

    class Driver:
        metadata = types.SimpleNamespace(id="speedfake")

        async def status(self):
            calls["n"] += 1
            if probe_delay:
                await asyncio.sleep(probe_delay)
            return CoreStatus(core_id="speedfake", state=CoreState.RUNNING,
                              health=HealthStatus.HEALTHY)

    m = CoreManager(store=_Store(), builtin_core_ids=frozenset())
    m.attach("speedfake", Driver(), state=CoreState.RUNNING)
    return m, calls


def test_status_cache_fresh_window_and_invalidate():
    async def run():
        m, calls = _manager()
        await m.status("speedfake")
        await m.status("speedfake")
        await m.status_all()
        assert calls["n"] == 1
        m.invalidate_status("speedfake")
        await m.status("speedfake")
        assert calls["n"] == 2
        # fresh=True always probes
        await m.status("speedfake", fresh=True)
        assert calls["n"] == 3
    asyncio.run(run())


def test_status_cache_singleflight_and_stale_while_revalidate():
    async def run():
        m, calls = _manager(probe_delay=0.05)
        # concurrent cold probes collapse into one
        await asyncio.gather(*(m.status("speedfake") for _ in range(5)))
        assert calls["n"] == 1
        # age the entry into the stale window: served instantly,
        # background refresh replaces it
        ts, status = m._status_cache["speedfake"]
        m._status_cache["speedfake"] = (ts - 10, status)
        t0 = time.perf_counter()
        got = await m.status("speedfake")
        assert time.perf_counter() - t0 < 0.04
        assert got.state == CoreState.RUNNING
        await asyncio.sleep(0.1)
        assert calls["n"] == 2
        # beyond stale window: awaits a fresh probe
        ts, status = m._status_cache["speedfake"]
        m._status_cache["speedfake"] = (ts - 3600, status)
        await m.status("speedfake")
        assert calls["n"] == 3
    asyncio.run(run())


def test_status_cache_unknown_core_still_raises():
    async def run():
        m, _ = _manager()
        with pytest.raises(Exception):
            await m.status("nope")
    asyncio.run(run())


def test_status_refresher_keeps_cache_warm():
    async def run():
        m, calls = _manager()
        await m.status("speedfake")
        assert calls["n"] == 1
        m.start_status_refresher(interval=0.05)
        await asyncio.sleep(0.16)
        m.stop_status_refresher()
        assert calls["n"] >= 3
    asyncio.run(run())


def test_status_cache_returns_copies():
    async def run():
        m, _ = _manager()
        a = await m.status("speedfake")
        a.enabled = not a.enabled
        b = await m.status("speedfake")
        assert b.enabled != a.enabled
    asyncio.run(run())


# --------------------------------------------------------------------- #
# batched service payloads == per-service payloads
# --------------------------------------------------------------------- #

def test_service_base_payloads_batched(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.persistence.models import (
        CoreHostModel, RHostModel, ServiceAdminModel,
        ServiceHostModel, ServiceModel)
    from app.platform import services as svc

    eng = create_engine(f"sqlite:///{tmp_path}/p.db")
    for model in (ServiceModel, RHostModel, CoreHostModel,
                  ServiceHostModel, ServiceAdminModel):
        model.__table__.create(eng)
    sf = sessionmaker(bind=eng)
    base = 987000
    with sf() as s:
        s.add(ServiceModel(id=base + 1, name="a"))
        s.add(ServiceModel(id=base + 2, name="b"))
        # svc a: one enabled host, one presentation-disabled, one
        # rhost-disabled, one dangling (core host row missing)
        s.add(CoreHostModel(id=base + 1, core_id="sing-box", inbound_tag="t1",
                            remark="h", address="1.1.1.1", extras={}))
        s.add(CoreHostModel(id=base + 2, core_id="sing-box", inbound_tag="t2",
                            remark="h", address="1.1.1.1",
                            extras={"is_disabled": True}))
        s.add(CoreHostModel(id=base + 3, core_id="sing-box", inbound_tag="t3",
                            remark="h", address="1.1.1.1", extras={}))
        for i, (ch, dis) in enumerate([(base + 1, False), (base + 2, False),
                                       (base + 3, True), (base + 99, False)]):
            s.add(RHostModel(id=base + 1 + i, core_id="sing-box",
                             inbound_tag=f"t{i}", presentation_kind="core_host",
                             core_host_id=ch, is_disabled=dis))
            s.add(ServiceHostModel(service_id=base + 1,
                                   rhost_id=base + 1 + i, sort=i))
        s.commit()
    services, total = svc.list_services(sf, limit=None)
    mine = [s for s in services if s["id"] in (base + 1, base + 2)]
    assert total >= 2
    batched = svc.service_base_payloads(sf, mine)
    singles = [svc.service_base_payload(sf, s) for s in mine]
    assert batched == singles
    by_id = {p["id"]: p for p in batched}
    assert by_id[base + 1]["host_count"] == 1
    assert by_id[base + 2]["host_count"] == 0
    assert by_id[base + 2]["broken"] is True
    # batched helpers
    assert svc.service_names(sf, [base + 1, base + 2]) == {
        base + 1: "a", base + 2: "b"}
    orders = svc.service_host_orders(sf, [base + 1])
    assert orders[base + 1][str(base + 1)] == 0
    assert svc.traffic_visibility(sf, [(1, base + 1)]) == {(1, base + 1): True}
