"""VLESS Encryption (mlkem768x25519plus) + XDRIVE transport helpers.

One source of truth for the string grammar Xray-core 26.11.9 speaks:

* server ``settings.decryption`` =
  ``mlkem768x25519plus.<mode>.<ticket-seconds>s[.<padding>…].<key>[.<key>…]``
* client ``encryption`` (share-link ``encryption=`` param / outbound
  ``settings.encryption``) =
  ``mlkem768x25519plus.<mode>.0rtt|1rtt[.<padding>…].<key>[.<key>…]``

``mode`` ∈ native | xorpub | random and must match on both sides.
VLESS Encryption protects against *config leakage* (per-connection
ephemeral ML-KEM-768 + X25519 keys cannot be reconstructed from a
leaked client config); it is NOT an anti-DPI feature and must never
be sold as one.

The panel auto-generates X25519 authentication (the ``xray vlessenc``
default pair): the server string carries the 32-byte private key, the
client string the derived public key, so the client string can always
be re-derived from the stored server string. ML-KEM-768 authentication
strings pasted by the operator are validated structurally; deriving
their client half needs the ML-KEM encapsulation key, which cannot be
recovered from the seed here — such inbounds must also carry the
client string (``vless_encryption_client``) or delivery fails loudly.

XDRIVE is Xray's storage transport: client and server never connect,
they exchange objects through Google Drive / S3 / an HTTP template /
a local folder. VLESS Encryption is mandatory on it and ``flow`` is
refused upstream. There is no standard share link; the de-facto
encodings are ``type=xdrive&extra=<xdriveSettings JSON>`` (mihomo
forks) and ``type=xdrive&xdrive=<xdriveSettings JSON>`` (hiddify
ray2sing) — delivery emits both plus the Xray JSON form.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Mapping

MODES = ("native", "xorpub", "random")
METHOD = "mlkem768x25519plus"
_PADDING_RE = re.compile(r"^\d+-\d+-\d+$")
_TICKET_RE = re.compile(r"^(\d+)s$")


class VlessEncError(ValueError):
    pass


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def parse_decryption(value: str) -> dict[str, Any]:
    """Validate a server ``decryption`` string; return its parts."""
    text = str(value or "").strip()
    parts = text.split(".")
    if len(parts) < 4 or parts[0] != METHOD:
        raise VlessEncError(
            f"decryption must start with '{METHOD}.<mode>.<seconds>s.<key>' "
            "(run `xray vlessenc` for a pair)")
    mode = parts[1]
    if mode not in MODES:
        raise VlessEncError(
            f"decryption mode '{mode}' is not one of {', '.join(MODES)}")
    ticket = _TICKET_RE.match(parts[2])
    if not ticket or not 1 <= int(ticket.group(1)) <= 86400:
        raise VlessEncError(
            "decryption ticket lifetime must be '<seconds>s' between 1s "
            f"and 86400s, got '{parts[2]}'")
    rest = parts[3:]
    padding: list[str] = []
    while rest and _PADDING_RE.match(rest[0]):
        padding.append(rest.pop(0))
    if not rest:
        raise VlessEncError("decryption string carries no key")
    for key in rest:
        try:
            raw = _b64url_decode(key)
        except Exception as exc:  # noqa: BLE001 - named refusal
            raise VlessEncError(
                "decryption key is not valid base64url") from exc
        # X25519 private = 32 B; ML-KEM-768 seed = 64 B.
        if len(raw) not in (32, 64):
            raise VlessEncError(
                f"decryption key decodes to {len(raw)} bytes — expected "
                "an X25519 private key (32) or ML-KEM-768 seed (64)")
    return {"mode": mode, "ticket_seconds": int(ticket.group(1)),
            "padding": padding, "keys": rest}


def parse_encryption(value: str) -> dict[str, Any]:
    """Validate a client ``encryption`` string; return its parts."""
    text = str(value or "").strip()
    parts = text.split(".")
    if len(parts) < 4 or parts[0] != METHOD:
        raise VlessEncError(
            f"encryption must start with '{METHOD}.<mode>.0rtt.<key>'")
    if parts[1] not in MODES:
        raise VlessEncError(
            f"encryption mode '{parts[1]}' is not one of {', '.join(MODES)}")
    if parts[2] not in ("0rtt", "1rtt"):
        raise VlessEncError(
            f"encryption RTT marker must be 0rtt or 1rtt, got '{parts[2]}'")
    rest = parts[3:]
    padding: list[str] = []
    while rest and _PADDING_RE.match(rest[0]):
        padding.append(rest.pop(0))
    if not rest:
        raise VlessEncError("encryption string carries no key")
    for key in rest:
        try:
            raw = _b64url_decode(key)
        except Exception as exc:  # noqa: BLE001
            raise VlessEncError(
                "encryption key is not valid base64url") from exc
        # X25519 public = 32 B; ML-KEM-768 encapsulation key = 1184 B.
        if len(raw) not in (32, 1184):
            raise VlessEncError(
                f"encryption key decodes to {len(raw)} bytes — expected "
                "an X25519 public key (32) or ML-KEM-768 key (1184)")
    return {"mode": parts[1], "rtt": parts[2], "padding": padding,
            "keys": rest}


def client_encryption_from_decryption(decryption: str) -> str | None:
    """Derive the client ``encryption`` string from the server string.

    Only X25519 authentication is derivable (public from private).
    Returns None for ML-KEM-768 authentication — the caller must then
    use an operator-supplied client string, never guess."""
    try:
        parsed = parse_decryption(decryption)
    except VlessEncError:
        return None
    if len(parsed["keys"]) != 1:
        return None
    raw = _b64url_decode(parsed["keys"][0])
    if len(raw) != 32:
        return None
    from app.crypto import x25519

    public = x25519.public_from_private(raw)
    parts = [METHOD, parsed["mode"], "0rtt", *parsed["padding"],
             _b64url(public)]
    return ".".join(parts)


def make_decryption(mode: str, ticket_seconds: int,
                    private_key_b64url: str) -> str:
    if mode not in MODES:
        raise VlessEncError(f"mode '{mode}' is not one of {', '.join(MODES)}")
    return f"{METHOD}.{mode}.{int(ticket_seconds)}s.{private_key_b64url}"


# --------------------------------------------------------------------- #
# XDRIVE settings (streamSettings.xdriveSettings)
# --------------------------------------------------------------------- #

XDRIVE_SERVICES = ("google-drive", "s3", "template", "local")
_XDRIVE_NUMERIC = {
    "segmentBytes": (1, 16 * 1024 * 1024),
    "flushIntervalMs": (0, 60000),
    "pollIntervalMs": (0, 60000),
    "maxPollIntervalMs": (0, 120000),
    "eagerWindowMs": (0, 3600000),
    "sessionTtlSeconds": (0, 86400),
    "concurrency": (0, 256),
    "holeTimeoutMs": (0, 3600000),
}
_TEMPLATE_OPS = ("put", "get", "delete", "list")


def validate_xdrive_settings(settings: Mapping[str, Any]) -> dict[str, Any]:
    """Validate + normalize an ``xdriveSettings`` mapping (Xray shape).

    Raises VlessEncError naming the exact problem; returns a clean copy
    carrying only known keys."""
    if not isinstance(settings, Mapping):
        raise VlessEncError("xdriveSettings must be an object")
    service = str(settings.get("service") or "").strip().lower()
    if service == "google drive":
        service = "google-drive"
    if service not in XDRIVE_SERVICES:
        raise VlessEncError(
            f"xdrive service '{service}' is not one of "
            f"{', '.join(XDRIVE_SERVICES)}")
    out: dict[str, Any] = {"service": service}
    folder = str(settings.get("remoteFolder") or "").strip()
    secrets = settings.get("secrets") or []
    if isinstance(secrets, str):
        secrets = [s for s in secrets.split(",")]
    secrets = [str(s) for s in secrets]
    if service == "google-drive":
        if not folder:
            raise VlessEncError(
                "xdrive google-drive needs remoteFolder (the Drive "
                "folder id)")
        if len(secrets) != 3 or not all(secrets):
            raise VlessEncError(
                "xdrive google-drive needs exactly 3 secrets: client id, "
                "client secret, refresh token")
    elif service == "s3":
        if not folder or folder.startswith("/") or ".." in folder.split("/"):
            raise VlessEncError(
                "xdrive s3 needs remoteFolder as a relative key prefix")
        if len(secrets) not in (2, 3) or not all(secrets):
            raise VlessEncError(
                "xdrive s3 needs 2 or 3 secrets: access key id, secret "
                "access key, optional session token")
        s3 = settings.get("s3") or {}
        if not isinstance(s3, Mapping):
            raise VlessEncError("xdrive s3 block must be an object")
        endpoint = str(s3.get("endpoint") or "").strip()
        bucket = str(s3.get("bucket") or "").strip()
        if not endpoint.startswith(("http://", "https://")):
            raise VlessEncError(
                "xdrive s3.endpoint must be an http(s) URL")
        if not bucket or "/" in bucket:
            raise VlessEncError("xdrive s3.bucket is required (no '/')")
        out["s3"] = {
            "endpoint": endpoint,
            "region": str(s3.get("region") or "us-east-1"),
            "bucket": bucket,
            "pathStyle": bool(s3.get("pathStyle", True)),
        }
    elif service == "template":
        template = settings.get("template")
        if isinstance(template, str):
            try:
                template = json.loads(template)
            except ValueError as exc:
                raise VlessEncError(
                    "xdrive template is not valid JSON") from exc
        if not isinstance(template, Mapping):
            raise VlessEncError(
                "xdrive template service needs a template object with "
                "put/get/delete/list operations")
        for op in _TEMPLATE_OPS:
            spec = template.get(op)
            if not isinstance(spec, Mapping) or not spec.get("url"):
                raise VlessEncError(
                    f"xdrive template.{op} needs at least a url")
        list_spec = template.get("list") or {}
        if not (list_spec.get("namesRegex") or list_spec.get("names-regex")):
            raise VlessEncError(
                "xdrive template.list needs namesRegex (capture group = "
                "object name)")
        out["template"] = dict(template)
    elif service == "local":
        if not folder:
            raise VlessEncError(
                "xdrive local needs remoteFolder (a folder both sides "
                "can see — test stands / shared disks only)")
    if folder:
        out["remoteFolder"] = folder
    if secrets:
        out["secrets"] = secrets
    for key, (lo, hi) in _XDRIVE_NUMERIC.items():
        value = settings.get(key)
        if value in (None, "", 0):
            continue
        try:
            number = int(value)
        except (TypeError, ValueError) as exc:
            raise VlessEncError(f"xdrive {key} must be a number") from exc
        if not lo <= number <= hi:
            raise VlessEncError(
                f"xdrive {key} {number} is outside {lo}..{hi}")
        out[key] = number
    if (out.get("maxPollIntervalMs") and out.get("pollIntervalMs")
            and out["maxPollIntervalMs"] < out["pollIntervalMs"]):
        raise VlessEncError(
            "xdrive maxPollIntervalMs must not be below pollIntervalMs")
    xmux = settings.get("xmux")
    if isinstance(xmux, Mapping) and xmux:
        out["xmux"] = dict(xmux)
    return out


def xdrive_link_params(settings: Mapping[str, Any]) -> dict[str, str]:
    """De-facto share-link params for XDRIVE (no standard exists):
    ``extra=`` (mihomo forks) and ``xdrive=`` (hiddify ray2sing) both
    carry the xdriveSettings JSON; service/remoteFolder/secrets ride
    alongside in the shape mihomo-fork link parsers read."""
    clean = validate_xdrive_settings(settings)
    blob = json.dumps(clean, separators=(",", ":"), sort_keys=True)
    params = {"extra": blob, "xdrive": blob, "service": clean["service"]}
    if clean.get("remoteFolder"):
        params["remoteFolder"] = clean["remoteFolder"]
    if clean.get("secrets"):
        params["secrets"] = ",".join(clean["secrets"])
    return params
