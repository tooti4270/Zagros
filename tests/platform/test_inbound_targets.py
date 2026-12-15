"""Inbound placement (targets): mapping CRUD, document filtering, spec
validation — plus the openconnect/strongswan wizard blueprints pinned
against their drivers' real validation with default field values.

Run: pytest tests/platform/test_inbound_targets.py -q
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from app.platform import inbound_targets as it  # noqa: E402
from app.studio.service import InboundSpec  # noqa: E402


class _FakeSF:
    """Minimal session_factory double backed by a dict (settings_kv only
    needs get/add/commit on SettingModel rows)."""

    def __init__(self):
        self.store: dict = {}

    def __call__(self):
        return _FakeSession(self.store)


class _FakeSession:
    def __init__(self, store):
        self._store = store

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, model, key):
        return self._store.get(key)

    def add(self, row):
        self._store[row.key] = row

    def commit(self):
        pass


@pytest.fixture()
def sf():
    return _FakeSF()


# --------------------------------------------------------------------- #
# mapping CRUD
# --------------------------------------------------------------------- #

def test_absent_mapping_means_runs_everywhere(sf):
    assert it.load_mapping(sf) == {}
    assert it.get_targets(sf, "xray", "in-1") is None
    assert it.mapping_for_core(sf, "xray") == {}


def test_set_get_delete_roundtrip(sf):
    assert it.set_targets(sf, "xray", "in-1", ["master", "2"]) == ["master", "2"]
    assert it.get_targets(sf, "xray", "in-1") == ["master", "2"]
    assert it.load_mapping(sf) == {"xray:in-1": ["master", "2"]}
    # overwrite, then delete
    it.set_targets(sf, "xray", "in-1", ["2"])
    assert it.get_targets(sf, "xray", "in-1") == ["2"]
    assert it.delete_targets(sf, "xray", "in-1") is True
    assert it.get_targets(sf, "xray", "in-1") is None
    assert it.delete_targets(sf, "xray", "in-1") is False  # already gone


def test_mapping_for_core_isolates_cores(sf):
    it.set_targets(sf, "xray", "a", ["master"])
    it.set_targets(sf, "sing-box", "a", ["1"])
    it.set_targets(sf, "sing-box", "b", ["master", "1"])
    assert it.mapping_for_core(sf, "sing-box") == {
        "a": ["1"], "b": ["master", "1"]}
    assert it.mapping_for_core(sf, "xray") == {"a": ["master"]}


def test_set_targets_normalises_and_validates(sf):
    assert it.set_targets(sf, "xray", "a", [" master ", 3, "3"]) == ["master", "3"]
    for bad in ([], ["nowhere"], [""], [None], "master", None, [1.5]):
        with pytest.raises(ValueError):
            it.set_targets(sf, "xray", "a", bad)
    # failed writes never clobbered the stored value
    assert it.get_targets(sf, "xray", "a") == ["master", "3"]


def test_corrupt_stored_row_reads_as_unplaced(sf):
    from app.platform import settings_kv

    settings_kv.save(sf, it.SETTINGS_KEY,
                     {"xray:a": ["bogus"], "junk": ["master"],
                      "xray:b": ["1"]})
    assert it.load_mapping(sf) == {"xray:b": ["1"]}


# --------------------------------------------------------------------- #
# filter_document
# --------------------------------------------------------------------- #

DOC = {"inbounds": [{"tag": "everywhere"}, {"tag": "master-only"},
                    {"tag": "node-only"}, {"port": 443}],
       "other": {"keep": True}}
MAPPING = {"xray:master-only": ["master"], "xray:node-only": ["7"]}


def _tags(doc):
    return [row.get("tag") for row in doc["inbounds"]]


def test_filter_absent_mapping_keeps_everything():
    assert _tags(it.filter_document(DOC, "xray", "master")) == _tags(DOC)
    assert _tags(it.filter_document(DOC, "xray", "7", {})) == _tags(DOC)


def test_filter_master_and_node():
    assert _tags(it.filter_document(DOC, "xray", "master", MAPPING)) == [
        "everywhere", "master-only", None]
    assert _tags(it.filter_document(DOC, "xray", "7", MAPPING)) == [
        "everywhere", "node-only", None]
    # a different node gets neither placed inbound
    assert _tags(it.filter_document(DOC, "xray", "8", MAPPING)) == [
        "everywhere", None]


def test_filter_can_empty_the_document_and_never_mutates_input():
    doc = {"inbounds": [{"tag": "node-only"}]}
    before = copy.deepcopy(doc)
    out = it.filter_document(doc, "xray", "master", MAPPING)
    assert out == {"inbounds": []}
    assert doc == before
    out2 = it.filter_document(DOC, "xray", "master", MAPPING)
    out2["inbounds"][0]["tag"] = "mutated"
    assert DOC["inbounds"][0]["tag"] == "everywhere"


def test_filter_document_for_loads_mapping(sf):
    it.set_targets(sf, "xray", "master-only", ["master"])
    out = it.filter_document_for(sf, DOC, "xray", "7")
    assert "master-only" not in _tags(out)


# --------------------------------------------------------------------- #
# InboundSpec.targets
# --------------------------------------------------------------------- #

def _spec(**kw):
    return InboundSpec(tag="t", protocol="vless", port=443, **kw)


def test_spec_targets_default_none_means_unchanged():
    assert _spec().targets is None


def test_spec_targets_normalised():
    assert _spec(targets=["master", "2", "2"]).targets == ["master", "2"]
    assert _spec(targets=[2]).targets == ["2"]  # JSON number node id


@pytest.mark.parametrize("bad", [[], ["nowhere"], [""], "master", [None]])
def test_spec_targets_reject_garbage(bad):
    with pytest.raises(ValidationError):
        _spec(targets=bad)


# --------------------------------------------------------------------- #
# openconnect / strongswan blueprints vs driver validation (defaults)
# --------------------------------------------------------------------- #

_SAMPLES = {"local": "203.0.113.10", "remote": "198.51.100.20",
            "tunnel_local": "10.99.0.1/30", "tunnel_remote": "10.99.0.2/30"}


def _blueprint_entries(core_id):
    """Spec entries exactly as the wizard builds them: tag/listen/port/
    protocol + settings{transport, security, field defaults}."""
    from app.studio.wizard import blueprint_for

    entries = []
    for proto in blueprint_for(core_id)["protocols"]:
        for transport in proto["transports"]:
            for security in transport["securities"]:
                settings = {"transport": transport["id"],
                            "security": security["id"]}
                for field in security["fields"]:
                    if "default" in field:
                        settings[field["key"]] = field["default"]
                    elif field.get("required"):
                        settings[field["key"]] = _SAMPLES[field["key"]]
                entries.append({
                    "tag": f"test-{proto['id']}", "listen": "0.0.0.0",
                    "port": proto["default_port"], "protocol": proto["id"],
                    **settings})
    return entries


@pytest.mark.parametrize("core_id,driver_path", [
    ("openconnect", "app.cores.drivers.openconnect.driver.OpenConnectDriver"),
    ("strongswan", "app.cores.drivers.strongswan.driver.StrongSwanDriver"),
])
def test_blueprint_defaults_pass_driver_validation(core_id, driver_path):
    import importlib

    module, _, name = driver_path.rpartition(".")
    driver = getattr(importlib.import_module(module), name)()
    from app.studio.validate import validate_against_schema

    entries = _blueprint_entries(core_id)
    assert entries, f"no blueprint cells for {core_id}"
    for entry in entries:
        doc = {"inbounds": [entry]}
        assert driver.validate_studio_document(doc) == [], entry
        assert validate_against_schema(
            doc, driver.metadata.config_schema) == [], entry
