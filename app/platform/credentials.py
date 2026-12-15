"""Rebecca credential_key derivation (seam map §2.3, C-3).

ONE derivation function for the Xray family: VMess/VLESS UUIDs and
Trojan/Shadowsocks passwords derive deterministically from the user's
single ``credential_key`` via HMAC-SHA256 over ``username | protocol``.
Legacy ``proxies`` rows for a key-managed user are MATERIALIZED from the
derivation at write time — the engine keeps reading ``proxies`` exactly
as before; the key is the management-layer source, the rows are its
projection.

Non-derivable scope: WireGuard keypairs, OpenVPN certificates and
SSH / SoftEther / PPTP account secrets have no single-key derivation.
They stay per-account, sealed in ``UserCoreAccountModel.credentials_enc``,
generated as before; this module never touches them, and a key rotation
re-issues them randomly through the existing revoke path instead.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid

XRAY_FAMILY = ("vmess", "vless", "trojan", "shadowsocks", "naive", "masque",
               "hysteria")
_ID_PROTOCOLS = ("vmess", "vless")


def generate_credential_key() -> str:
    """A fresh credential key: 32 hex chars (Rebecca's manual-entry
    format, so a generated key is always a valid manual entry too)."""
    return secrets.token_hex(16)


def normalize_credential_key(value: str) -> str:
    """Rebecca's input rule (credentials.go): a 32-char hex key or a
    UUID, stored as the bare lowercase hex (dashes stripped). Raises
    ValueError with Rebecca's verbatim message."""
    cleaned = str(value).strip().lower().replace("-", "")
    ok = len(cleaned) == 32
    if ok:
        try:
            bytes.fromhex(cleaned)
        except ValueError:
            ok = False
    if not ok:
        raise ValueError("credential_key must be a 32 character hex key or UUID")
    return cleaned


def _key_bytes(credential_key: str) -> bytes:
    normalized = credential_key.strip().lower().replace("-", "")
    return bytes.fromhex(normalized)


def key_fingerprint(credential_key: str) -> str:
    """Short stable fingerprint of a key — embedded in key-subscription
    tokens so a rotation invalidates every previously minted key URL
    without storing the key itself in the token."""
    return hashlib.sha256(_key_bytes(credential_key)).hexdigest()[:24]


def derive(credential_key: str, username: str, protocol: str) -> dict:
    """Derive one protocol's credential settings from the key.

    Returns ``{"id": <uuid>}`` for VMess/VLESS and
    ``{"password": <hex>}`` for Trojan/Shadowsocks/Naive. Deterministic: the
    same (key, username, protocol) always yields the same credential,
    which is what makes revoke-by-rotation work — change the key and
    every derived credential changes with it."""
    protocol = str(protocol).lower()
    if protocol not in XRAY_FAMILY:
        raise ValueError(f"protocol '{protocol}' has no key derivation")
    digest = hmac.new(
        _key_bytes(credential_key),
        f"{username}|{protocol}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    if protocol in _ID_PROTOCOLS:
        raw = bytearray(digest[:16])
        raw[6] = (raw[6] & 0x0F) | 0x50  # version 5 (name-based)
        raw[8] = (raw[8] & 0x3F) | 0x80  # RFC 4122 variant
        return {"id": str(uuid.UUID(bytes=bytes(raw)))}
    return {"password": digest.hex()[:32]}


def materialize_settings(credential_key: str, username: str,
                         protocol: str, base: dict | None = None) -> dict:
    """Full proxy settings for one protocol: the protocol's own defaults
    (method, flow, …) with the derived credential overlaid. This is the
    write-time materialization the seam map prescribes — the stored
    ``proxies`` row is complete and engine-shaped."""
    from app.models.proxy import ProxyTypes

    settings = ProxyTypes(protocol).settings_model().dict(no_obj=True)
    if base:
        settings.update({k: v for k, v in base.items() if v is not None})
    settings.update(derive(credential_key, username, protocol))
    return settings
