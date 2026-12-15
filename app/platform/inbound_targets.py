"""Inbound placement ("targets"): which hosts an inbound runs on.

An inbound lives in its core's studio document (one document per core,
shared by master + every node), but the operator may want it served only
on the master, only on one node, or on a chosen subset. Placement is
therefore kept OUTSIDE the document — a single settings row mapping
``"core_id:tag"`` to a list of targets (``"master"`` and/or node ids as
strings) — and applied as a filter at the two moments a document leaves
the panel:

* master materialization (``_materialize_studio``) drops inbounds whose
  targets exclude ``"master"`` from the copy handed to the driver;
* node sync (``sync_node``) drops inbounds whose targets exclude that
  node before the document is pushed.

An inbound with NO stored mapping runs everywhere (the historical
behaviour), so existing installs are untouched until an operator picks
a placement. The stored document itself is never filtered.
"""
from __future__ import annotations

import copy
from typing import Any

from app.platform import settings_kv

#: SettingModel key holding the whole placement map.
SETTINGS_KEY = "inbound_targets"
MASTER = "master"


def _mapping_key(core_id: str, tag: str) -> str:
    return f"{core_id}:{tag}"


def clean_targets(targets: Any) -> list[str]:
    """Normalise/validate a target list; ValueError on anything unusable.

    Accepts ``"master"`` and node ids (strings or ints), strips blanks
    and duplicates, and refuses an empty result — an inbound that runs
    nowhere is a delete, not a placement. Node EXISTENCE is the caller's
    check (it needs the node table); shape is enforced here so no write
    path can store garbage.
    """
    if isinstance(targets, (str, bytes)) or not isinstance(targets, (list, tuple)):
        raise ValueError("targets must be a list of 'master' and/or node ids")
    cleaned: list[str] = []
    for item in targets:
        text = str(item).strip() if isinstance(item, (str, int)) else ""
        if text != MASTER and not text.isdigit():
            raise ValueError(
                f"invalid inbound target {item!r} — expected 'master' "
                "or a node id")
        if text not in cleaned:
            cleaned.append(text)
    if not cleaned:
        raise ValueError(
            "targets must name at least one place the inbound runs "
            "('master' and/or a node id)")
    return cleaned


def load_mapping(session_factory) -> dict[str, list[str]]:
    """The full ``{"core_id:tag": [targets]}`` map, sanitised.

    A missing/corrupt row reads as ``{}`` (= everything runs everywhere):
    placement must never break materialization or sync.
    """
    raw = settings_kv.load(session_factory, SETTINGS_KEY, {}) or {}
    if not isinstance(raw, dict):
        return {}
    mapping: dict[str, list[str]] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or ":" not in key:
            continue
        try:
            mapping[key] = clean_targets(value)
        except ValueError:
            continue  # a hand-edited row must not wedge every apply
    return mapping


def get_targets(session_factory, core_id: str, tag: str) -> list[str] | None:
    """Stored placement for one inbound, or None (= runs everywhere)."""
    return load_mapping(session_factory).get(_mapping_key(core_id, tag))


def mapping_for_core(session_factory, core_id: str) -> dict[str, list[str]]:
    """``{tag: [targets]}`` for one core (only placed inbounds)."""
    prefix = f"{core_id}:"
    return {key[len(prefix):]: targets
            for key, targets in load_mapping(session_factory).items()
            if key.startswith(prefix)}


def set_targets(session_factory, core_id: str, tag: str,
                targets: Any) -> list[str]:
    """Store one inbound's placement (validated); returns what was stored."""
    cleaned = clean_targets(targets)
    mapping = load_mapping(session_factory)
    mapping[_mapping_key(core_id, tag)] = cleaned
    settings_kv.save(session_factory, SETTINGS_KEY, mapping)
    return cleaned


def delete_targets(session_factory, core_id: str, tag: str) -> bool:
    """Drop one inbound's placement; True when a mapping existed."""
    mapping = load_mapping(session_factory)
    if mapping.pop(_mapping_key(core_id, tag), None) is None:
        return False
    settings_kv.save(session_factory, SETTINGS_KEY, mapping)
    return True


def filter_document(document: Any, core_id: str, target: str,
                    mapping: dict[str, list[str]] | None = None) -> Any:
    """Copy of *document* keeping only inbounds placed on *target*.

    *mapping* is the full placement map (see :func:`load_mapping`);
    ``None`` means no placements are known, so everything is kept — the
    same rule as an absent per-inbound entry. Inbounds without a tag
    cannot be placed and are always kept. The input is never mutated.
    """
    if not isinstance(document, dict):
        return copy.deepcopy(document)
    filtered = copy.deepcopy(document)
    inbounds = filtered.get("inbounds")
    if not isinstance(inbounds, list) or not mapping:
        return filtered
    target = str(target)
    kept = []
    for inbound in inbounds:
        tag = inbound.get("tag") if isinstance(inbound, dict) else None
        targets = mapping.get(_mapping_key(core_id, str(tag))) if tag else None
        if targets is None or target in targets:
            kept.append(inbound)
    filtered["inbounds"] = kept
    return filtered


def filter_document_for(session_factory, document: Any, core_id: str,
                        target: str) -> Any:
    """filter_document with the mapping loaded from the settings row."""
    return filter_document(document, core_id, target,
                           load_mapping(session_factory))
