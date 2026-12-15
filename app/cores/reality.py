"""Persisted REALITY identity for wizard inbounds (xray + sing-box).

A REALITY listener's identity is its x25519 private key + shortIds: every
delivered client config embeds the derived public key (``pbk``) and one
shortId (``sid``).  Minting either at render/apply time silently rotates
the listener under every customer, so the wizard document itself carries
``reality_private_key`` / ``reality_short_ids`` and every render path is a
pure function of the document.  ``normalize_reality_entry`` is the ONE
place identity is minted or migrated (harvested from the native config a
pre-fix panel last applied); drivers call it from
``normalize_studio_document`` before materialize+persist.
"""
from __future__ import annotations

import base64
import copy
import re
import secrets
from typing import Any, Callable

from app.cores.exceptions import CoreError

REALITY_FIELDS = ("reality_private_key", "reality_short_ids", "public_key")
_SHORT_ID_RE = re.compile(r"^[0-9a-fA-F]+$")


def _enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_private_key(value: Any, *, tag: str) -> bytes:
    """Strict 32-byte base64url (padding optional) or CoreError."""
    text = str(value or "").strip()
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text):
        raise CoreError(
            f"studio inbound '{tag}': reality_private_key is not "
            "base64url key material.")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # noqa: BLE001 — binascii.Error et al.
        raise CoreError(
            f"studio inbound '{tag}': reality_private_key is not "
            "valid base64url.") from exc
    if len(raw) != 32 or _enc(raw) != text.rstrip("="):
        raise CoreError(
            f"studio inbound '{tag}': reality_private_key must decode "
            f"to exactly 32 bytes (got {len(raw)}).")
    return raw


def public_from_private_text(private_text: str, *, tag: str) -> str:
    from app.crypto import x25519

    return _enc(x25519.public_from_private(
        decode_private_key(private_text, tag=tag)))


def validate_short_ids(value: Any, *, tag: str) -> list[str]:
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise CoreError(
            f"studio inbound '{tag}': reality_short_ids must be a list "
            "of hex strings.")
    out: list[str] = []
    for item in value:
        text = str(item or "").strip()
        if (not text or len(text) > 16 or len(text) % 2
                or not _SHORT_ID_RE.fullmatch(text)):
            raise CoreError(
                f"studio inbound '{tag}': reality shortId {item!r} is "
                "invalid — shortIds are non-empty even-length hex, "
                "at most 16 characters.")
        lowered = text.lower()
        if lowered not in out:
            out.append(lowered)
    if not out:
        raise CoreError(
            f"studio inbound '{tag}': reality_short_ids must not be empty.")
    return out


def resolve_reality(raw: dict[str, Any], *, tag: str) -> tuple[str, str, list[str]]:
    """(private, public, short_ids) for a wizard entry — deterministic.

    Explicit spec values win and are validated; a pasted ``public_key``
    without its private half (or mismatching it) is refused — that was
    the footgun that produced links no listener could ever accept.
    Missing identity is minted ephemerally ONLY as a compat fallback for
    direct translator calls on un-normalized documents; every real apply
    path normalizes (and persists) first, so production renders never
    take that branch.
    """
    private = str(raw.get("reality_private_key") or "").strip()
    public_given = str(raw.get("public_key") or "").strip()
    if private:
        public = public_from_private_text(private, tag=tag)
        private = _enc(decode_private_key(private, tag=tag))
        if public_given and public_given.rstrip("=") != public:
            raise CoreError(
                f"studio inbound '{tag}': public_key does not match "
                "reality_private_key — clear public_key (it is derived "
                "from the private key) or paste the matching pair.")
    elif public_given:
        raise CoreError(
            f"studio inbound '{tag}': public_key alone cannot serve "
            "REALITY — the listener needs the matching private key. "
            "Clear public_key to auto-generate a keypair with the "
            "inbound, or supply reality_private_key as well.")
    else:
        from app.crypto import x25519

        priv_raw, pub_raw = x25519.generate_keypair()
        private, public = _enc(priv_raw), _enc(pub_raw)
    short_raw = raw.get("reality_short_ids")
    # explicit [] is malformed, not "missing" — validate_short_ids refuses
    short_ids = (validate_short_ids(short_raw, tag=tag)
                 if short_raw not in (None, "")
                 else [secrets.token_hex(8)])
    return private, public, short_ids


def normalize_reality_entry(
    entry: dict[str, Any],
    *,
    harvest: dict[str, tuple[Any, Any]] | None = None,
) -> None:
    """Fill/validate persisted REALITY identity on ONE wizard entry.

    ``harvest`` maps tag → (private, short_ids) read from the native
    config the core last applied; migration adopts it so customers keep
    working across the upgrade.  A harvested private key is listener
    truth, so a stale pasted ``public_key`` is repaired to the derived
    value; an explicitly-spec'd private key with a mismatching
    ``public_key`` is refused instead.
    """
    tag = str(entry.get("tag") or "")
    private = str(entry.get("reality_private_key") or "").strip()
    short_raw = entry.get("reality_short_ids")
    harvested_private, harvested_shorts = (harvest or {}).get(tag, (None, None))
    adopted = False
    if not private and harvested_private:
        try:
            decode_private_key(harvested_private, tag=tag)
        except CoreError:
            harvested_private = None  # unusable native material: mint fresh
        else:
            private = str(harvested_private).strip()
            adopted = True
    if short_raw in (None, "") and harvested_shorts:
        try:
            short_raw = validate_short_ids(harvested_shorts, tag=tag)
        except CoreError:
            short_raw = None
    if not private:
        if str(entry.get("public_key") or "").strip():
            raise CoreError(
                f"studio inbound '{tag}': public_key alone cannot serve "
                "REALITY — clear it (a keypair is auto-generated and "
                "kept with the inbound) or supply reality_private_key.")
        from app.crypto import x25519

        priv_raw, _pub_raw = x25519.generate_keypair()
        private = _enc(priv_raw)
    public = public_from_private_text(private, tag=tag)
    given = str(entry.get("public_key") or "").strip()
    if given and given.rstrip("=") != public and not adopted:
        raise CoreError(
            f"studio inbound '{tag}': public_key does not match "
            "reality_private_key — clear public_key (it is derived "
            "from the private key) or paste the matching pair.")
    entry["reality_private_key"] = _enc(decode_private_key(private, tag=tag))
    entry["reality_short_ids"] = (
        validate_short_ids(short_raw, tag=tag)
        if short_raw not in (None, "") else [secrets.token_hex(8)])
    entry["public_key"] = public


def normalize_reality_document(
    document: dict[str, Any],
    *,
    is_wizard_entry: Callable[[dict[str, Any]], bool],
    harvest: dict[str, tuple[Any, Any]] | None = None,
    public_key_implies_reality: bool = False,
) -> dict[str, Any]:
    """Normalize every wizard REALITY entry in a studio document.

    Returns a NEW document (the caller's is untouched) so boot hydration
    can diff-and-persist; native (Advanced Mode) entries pass through —
    they already carry their identity in native shape.
    """
    doc = copy.deepcopy(document or {})
    inbounds = doc.get("inbounds")
    if not isinstance(inbounds, list):
        return doc
    for entry in inbounds:
        if not isinstance(entry, dict) or not is_wizard_entry(entry):
            continue
        security = str(entry.get("security") or "").lower()
        # sing-box legacy: a pasted public_key implied REALITY even when
        # security said otherwise (its translator triggered on either).
        if security == "reality" or (
                public_key_implies_reality
                and str(entry.get("public_key") or "").strip()):
            normalize_reality_entry(entry, harvest=harvest)
    return doc
