"""Panel-side service layer for native Zagros nodes.

Every node operation lives here rather than in the router: pairing has a
state machine (pending → connected → error) with an **irreversible** step in
the middle (the node burns its one-time token), so the ordering, the
rollback rules and the "never leave an orphan authority behind" guarantees
need to be testable in one place.

Two invariants this module protects:

1. **A fingerprint is never trusted implicitly.** Pairing requires the
   operator's pin and verifies it against the certificate the node actually
   serves on the control plane — the node equivalent of checking an SSH host
   key before typing "yes".
2. **No orphan panel authority.** If registration succeeds on the node but
   persistence fails, the freshly issued signing key is revoked remotely
   before the error is reported.

Nova-style onboarding adds one bounded exception to (1): when the panel
itself minted the node's one-time token (a sudo act, in the create-node
flow) and that token is still inside its short lifetime,
:func:`reconnect` may complete the FIRST pairing automatically — the
token is the operator's authorisation, delivered to the node by the
operator's own hand via the installer command. The certificate the node
serves is pinned as the expectation, so every later automatic re-pair
falls under invariant (1) again. A row whose token is missing, legacy
(no recorded deadline) or expired is never auto-paired.
"""
from __future__ import annotations

from app.platform.account_ownership import account_owners as all_account_owners

import asyncio
import base64
import copy
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any

from sqlalchemy import select

from app import logger

from app.nodes.client import (
    NodeClientError,
    ZagrosNodeClient,
    fetch_node_info,
    fetch_pinned_certificate,
)
from app.nodes.models import (
    NODE_ACTIONS,
    Discovery,
    InstallerCommand,
    NodeCores,
    NodeCreate,
    NodeUpdate,
    NodeView,
    PairingStatus,
    SyncResult,
)

# Where the generated installer script is fetched from. It lives in
# zagros-scripts next to the panel's own installer, so a node is installed
# from one repository — the agent repository builds the image and nothing
# else. Overridable so forks and air-gapped setups can serve their own copy.
SCRIPTS_REPO_RAW = os.environ.get(
    "ZAGROS_SCRIPTS_REPO_RAW",
    "https://raw.githubusercontent.com/ZagrosGM/zagros-scripts")
NODE_INSTALLER_SCRIPT = "install-node.sh"
# How long a "does that tag exist?" answer is trusted: tag lookups are cheap
# but they are still a network call on the path of every installer command.
_REF_LOOKUP_TTL = 3600.0
_ref_cache: tuple[str, float] | None = None


def _scripts_ref_exists(ref: str, timeout: float = 4.0) -> bool:
    """Does ``install-node.sh`` exist in zagros-scripts at this ref?"""
    import requests

    url = f"{SCRIPTS_REPO_RAW}/{ref}/{NODE_INSTALLER_SCRIPT}"
    try:
        response = requests.head(url, timeout=timeout, allow_redirects=True)
    except Exception:  # noqa: BLE001 - offline is an answer, not an error
        return False
    return response.status_code == 200


def installer_scripts_ref() -> str:
    """The zagros-scripts ref a new node should install from.

    A released panel wants the installer that shipped with it — that is what
    makes a node installed a year from now reproducible. But a development
    build carries a version nobody has tagged yet, and a 404 on the node is a
    far worse outcome than tracking the branch. So: the matching tag when it
    exists, ``main`` when it does not.
    """
    override = (os.environ.get("ZAGROS_SCRIPTS_REF") or "").strip()
    if override:
        return override
    global _ref_cache
    now = time.monotonic()
    if _ref_cache and now - _ref_cache[1] < _REF_LOOKUP_TTL:
        return _ref_cache[0]
    ref = "main"
    try:
        from app import __version__

        tag = f"v{__version__}"
        if _scripts_ref_exists(tag):
            ref = tag
    except Exception:  # noqa: BLE001 - never fail an installer for this
        ref = "main"
    _ref_cache = (ref, now)
    return ref


# --------------------------------------------------------------------------- #
# the fork's own agent build, served by the panel itself
# --------------------------------------------------------------------------- #
# The generated install path must deliver THIS fork's agent build: the
# stock upstream agent (0.3.7, ghcr.io/zagrosgm/zagros-node:latest) rejects
# this panel's query-bearing signed calls (§1 L2 signature scope) with
# 401 — pairing succeeds against it, lifecycle-with-wait does not. So the
# panel serves the installer, the host CLI, the accounting agent and a
# pinned source tarball of the fork's zagros-node tree from
# app/nodes/assets (provenance: MANIFEST.md there), the generated
# commands point at those token-scoped URLs, and the node builds the
# image locally under a tag pinned to the exact agent commit. Nothing in
# the generated path is fetched from upstream any more;
# ``installer_scripts_ref`` above survives only for the legacy manual
# flow's tests.
NODE_AGENT_COMMIT = "4dec670a42ac17909f75ed510fd7991ad9d82941"
NODE_AGENT_IMAGE = "zagros-node:4dec670"
# Prebuilt pinned agent image (docker save | gzip of NODE_AGENT_IMAGE,
# built once from the pinned source above): the panel serves it under the
# same live-token rule and the installer `docker load`s it after a SHA-256
# check instead of compiling on the node (~7 min -> download + load).
# The source tarball stays in the generated command as the automatic
# fallback if the image download/load ever fails. Regenerate + re-pin
# together (MANIFEST.md has the recipe); tests keep the three agreeing.
NODE_AGENT_IMAGE_FILE = "zagros-node-image.tar.gz"
NODE_AGENT_IMAGE_SHA256 = "166c181f945a0ca5119225338a407cb2cbcc10772744f3899c2e7d93801bbb79"
NODE_ASSETS_DIR = Path(__file__).parent / "assets"
NODE_ASSETS = {
    "installer": ("install-node.sh", "text/plain"),
    "source": ("zagros-node-source.tar.gz", "application/gzip"),
    "cli": ("zagros-node", "text/plain"),
    "accounting": ("zagros-ssh-accounting-agent", "text/plain"),
}
_asset_cache: dict[str, bytes] = {}


def _asset_bytes(kind: str) -> bytes | None:
    filename = NODE_ASSETS[kind][0]
    if kind not in _asset_cache:
        try:
            _asset_cache[kind] = (NODE_ASSETS_DIR / filename).read_bytes()
        except OSError:
            return None
    return _asset_cache[kind]


def _prebuilt_image_path() -> Path | None:
    """The panel-served prebuilt agent image tarball, when baked in."""
    path = NODE_ASSETS_DIR / NODE_AGENT_IMAGE_FILE
    try:
        return path if path.is_file() and path.stat().st_size > 0 else None
    except OSError:
        return None


async def _panel_base(runtime, base_url: str | None = None) -> str:
    """The panel's public base URL, for baking asset URLs into commands.

    An explicit value (the API layer derives one from the request) wins;
    otherwise the portal's configured public base URL. Empty when neither
    is known — generated commands then carry relative asset paths, and
    the dashboard's bootstrap command (always request-derived) remains
    the reliable one-liner.
    """
    if base_url:
        return base_url.rstrip("/")
    try:
        settings = (await runtime.portal_settings
                    .get_portal_settings()).normalize()
        return (settings.public_base_url() or "").rstrip("/")
    except Exception:  # noqa: BLE001 — a command must never fail for this
        return ""


PANEL_ID_PREFIX = "panel-"
# Cores whose accounts live INSIDE their config document instead of the
# platform account table (see app/platform/provisioning.py).
LEGACY_CORE_ID = "xray"


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _settings(row) -> dict[str, Any]:
    return dict(row.settings_json or {})


def _normalize_fingerprint(value: str) -> str:
    return "".join(char for char in (value or "").lower() if char in "0123456789abcdef")


def panel_id(runtime) -> str:
    """Stable, non-secret identifier this panel presents when registering."""
    return PANEL_ID_PREFIX + hashlib.sha256(runtime.cipher._key).hexdigest()[:24]


# --------------------------------------------------------------------------- #
# persistence helpers
# --------------------------------------------------------------------------- #
def _get_row(runtime, node_id: int):
    from app.persistence.models import NodeModel

    with runtime.session_factory() as session:
        row = session.get(NodeModel, node_id)
        if row is None:
            return None
        session.expunge(row)
        return row


def _persist(runtime, mutate):
    """Open a session, run ``mutate(session)``, commit and return its result.

    Each mutation is responsible for its own ``refresh``/``expunge``: rows are
    handed back detached so callers can read them after the session is closed.
    """
    def _run():
        with runtime.session_factory() as session:
            result = mutate(session)
            session.commit()
            return result
    return _run


def _view(row) -> NodeView:
    settings = _settings(row)
    return NodeView(
        id=row.id,
        name=row.name,
        address=row.address,
        port=row.port,
        api_port=getattr(row, "api_port", 62051) or 62051,
        status=row.status,
        usage_coefficient=row.usage_coefficient,
        add_as_new_host=bool(getattr(row, "add_as_new_host", False)),
        agent_type=row.agent_type,
        agent_identity=row.agent_identity,
        registration_token_expires_at=(
            row.registration_token_expires_at.isoformat()
            if getattr(row, "registration_token_expires_at", None) else None),
        certificate_fingerprint=row.certificate_fingerprint,
        expected_certificate_fingerprint=getattr(
            row, "expected_certificate_fingerprint", None),
        agent_version=getattr(row, "agent_version", None),
        last_seen=row.last_seen.isoformat() if row.last_seen else None,
        last_error=getattr(row, "last_error", None),
        pending=row.status != "connected",
        health=settings.get("health"),
        cores=NodeCores(**settings["cores"]) if settings.get("cores") else None,
    )


def _seal_token(runtime, node_identity: str, token: str) -> str:
    return runtime.cipher.encrypt_json(
        {"registration_token": token}, aad=f"node-token:{node_identity}")


def _row_token(runtime, row) -> str | None:
    """The node's one-time registration token, however it came to be sealed.

    The token is sealed under the node's identity at the time — a bare
    ``pending:<name>`` while the node is unpaired, the agent's id afterwards.
    Re-installing the agent changes that id underneath us, so a single guess
    is not enough: an operator who rotates the token of a node whose agent was
    reinstalled would otherwise be told (wrongly) that no token exists.
    """
    blob = getattr(row, "registration_token_enc", "") or ""
    if not blob:
        return None
    for identity in (getattr(row, "agent_identity", "") or "",
                     f"pending:{getattr(row, 'name', '') or ''}"):
        if not identity:
            continue
        token = _unseal_token(runtime, identity, blob)
        if token:
            return token
    return None


def _unseal_token(runtime, node_identity: str, blob: str) -> str | None:
    if not blob:
        return None
    try:
        value = runtime.cipher.decrypt_json(blob, aad=f"node-token:{node_identity}")
    except Exception:  # noqa: BLE001 — a lost key must not mask the real error
        return None
    return str(value.get("registration_token") or "") or None


# --------------------------------------------------------------------------- #
# the bounded mint: how long a panel-issued token authorises auto-pairing
# --------------------------------------------------------------------------- #
def _token_ttl() -> _dt.timedelta:
    """Lifetime of a panel-minted registration token (default 30 minutes)."""
    try:
        minutes = int(os.environ.get("ZAGROS_NODE_TOKEN_TTL_MINUTES", "30"))
    except ValueError:
        minutes = 30
    return _dt.timedelta(minutes=max(1, minutes))


def _token_deadline() -> _dt.datetime:
    return _now() + _token_ttl()


def _auto_pair_state(row) -> str:
    """May this row's live token authorise an automatic first pairing?

    ``eligible`` — a panel-minted token with a recorded deadline still in
    the future. ``expired`` — such a token exists but its window closed
    (the operator must regenerate the command). ``none`` — no token, or a
    legacy token minted before deadlines existed: automatic pairing is
    never authorised, exactly as bug hunt §1 H2 requires.
    """
    if not (getattr(row, "registration_token_hash", "") or ""):
        return "none"
    expires = getattr(row, "registration_token_expires_at", None)
    if expires is None:
        return "none"
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=_dt.timezone.utc)
    return "eligible" if expires > _now() else "expired"


# --------------------------------------------------------------------------- #
# client construction
# --------------------------------------------------------------------------- #
def _client(runtime, row) -> ZagrosNodeClient:
    import base64 as _b64

    if row.agent_type != "zagros_native" or not row.agent_identity \
            or not row.agent_credentials_enc:
        raise NodeClientError("node is not paired yet")
    credentials = runtime.cipher.decrypt_json(
        row.agent_credentials_enc, aad=f"node-agent:{row.agent_identity}")
    key = _b64.b64decode(credentials["signing_key"])
    cert = str((row.settings_json or {}).get("certificate_pem") or "")
    if len(key) != 32 or not cert:
        raise NodeClientError("node credentials are incomplete")
    return ZagrosNodeClient(row.address, row.port, row.agent_identity, key, cert,
                            api_port=getattr(row, "api_port", None))


# --------------------------------------------------------------------------- #
# listing
# --------------------------------------------------------------------------- #
async def list_nodes(runtime) -> list[NodeView]:
    from app.persistence.models import NodeModel

    def load():
        with runtime.session_factory() as session:
            rows = session.execute(select(NodeModel)).scalars().all()
            views = [_view(row) for row in rows]
            for row in rows:
                session.expunge(row)
            return views
    return await asyncio.to_thread(load)


async def get_node(runtime, node_id: int) -> NodeView | None:
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    return None if row is None else _view(row)


# --------------------------------------------------------------------------- #
# create + installer command
# --------------------------------------------------------------------------- #
def _installer_command(row, token: str | None, *, rotated: bool = False,
                       base_url: str = "",
                       expires_at: _dt.datetime | None = None) -> InstallerCommand:
    shown_token = token or "<TOKEN>"
    assets = f"{base_url}/node-bootstrap/{shown_token}"
    prebuilt = _prebuilt_image_path() is not None
    image_args = (
        f" --agent-image-url {assets}/agent-image.tar.gz"
        f" --agent-image-sha256 {NODE_AGENT_IMAGE_SHA256}"
        if prebuilt else "")
    command = (
        f"curl -fsSL {assets}/install-node.sh | bash -s --"
        + image_args
        + f" --agent-source-url {assets}/agent-source.tar.gz"
        f" --cli-url {assets}/cli"
        f" --accounting-url {assets}/accounting-agent"
        f" --image {NODE_AGENT_IMAGE}"
        f" --panel-id {row.panel_id}"
        f" --token {shown_token}"
        f" --name {row.name}"
        f" --address {row.address}"
        f" --port {row.port}"
        f" --api-port {getattr(row, 'api_port', 62051)}"
    )
    notes = [
        "۱) اول در فایروال سرور نود (پنل ابری مثل Lightsail/AWS و فایروال "
        f"خود سرور) این دو پورت TCP را باز کن: {row.port} و "
        f"{getattr(row, 'api_port', 62051)} — اگر بسته باشند پنل به نود نمی‌رسد.",
        "۲) همین یک دستور را با کاربر root روی سرور نود اجرا کن؛ چیز دیگری "
        "لازم نیست.",
        ("۳) ایمیج آمادهٔ ایجنت از خود پنل دانلود و نصب می‌شود (بدون "
         "کامپایل روی نود، معمولاً ۱ تا ۳ دقیقه)؛ اگر دانلود ایمیج نشد، "
         "خودش از سورس می‌سازد." if prebuilt else
         "۳) ایجنت از سورسِ خود پنل روی نود ساخته می‌شود (چند دقیقه طول "
         "می‌کشد)."),
        "۴) بعد از بالا آمدن ایجنت، پنل خودش نود را وصل می‌کند (هر ۱۵ ثانیه "
        "چک می‌کند)؛ وضعیت زنده را همین‌جا می‌بینی.",
    ]
    if token:
        if expires_at is not None:
            notes.insert(1, "توکن یک‌بارمصرف است و تا "
                         f"{expires_at.strftime('%H:%M UTC')} اعتبار دارد؛ "
                         "اگر تمام شد، دستور جدید بساز.")
        else:
            notes.insert(1, "توکن یک‌بارمصرف است — اگر گم شد یا تمام شد، "
                            "دستور جدید بساز.")
    if rotated:
        notes.insert(0, "توکن قبلی با این دستور باطل شد.")
    return InstallerCommand(
        command=command, panel_id=row.panel_id, registration_token=token,
        token_expires_at=expires_at.isoformat() if expires_at else None,
        notes=notes, agent_image=NODE_AGENT_IMAGE, prebuilt_image=prebuilt,
        firewall_ports=[int(row.port),
                        int(getattr(row, "api_port", 62051) or 62051)])


async def create_node(runtime, body: NodeCreate, *,
                      base_url: str | None = None) -> tuple[NodeView, InstallerCommand]:
    from app.persistence.models import NodeModel

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    deadline = _token_deadline()

    def mutate(session):
        if session.scalar(select(NodeModel).where(NodeModel.name == body.name)):
            raise ValueError(f"node '{body.name}' already exists")
        row = NodeModel(
            name=body.name, address=body.address, port=body.port,
            api_port=body.api_port, status="pending",
            usage_coefficient=body.usage_coefficient,
            # f-nodehosts-1: a compat-API client omitting the field gets the
            # documented default (True), not the DB column's False.
            add_as_new_host=True if body.add_as_new_host is None
            else bool(body.add_as_new_host),
            agent_type="zagros_native",
            panel_id=panel_id(runtime),
            registration_token_hash=token_hash,
            registration_token_enc=_seal_token(runtime, f"pending:{body.name}", token),
            registration_token_expires_at=deadline,
            created_at=_now(),
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        session.expunge(row)
        return row

    row = await asyncio.to_thread(_persist(runtime, mutate))
    return _view(row), _installer_command(
        row, token, base_url=await _panel_base(runtime, base_url),
        expires_at=deadline)


async def installer_command(runtime, node_id: int, *,
                            rotate: bool = False,
                            base_url: str | None = None) -> InstallerCommand:
    """Show (or reissue) the installer command for a node."""
    from app.persistence.models import NodeModel

    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    base = await _panel_base(runtime, base_url)
    if not rotate:
        token = _row_token(runtime, row)
        if row.status == "connected" and token is not None:
            # f-nodetoken-1: the dialog promises "sealed only until pairing
            # completes". A paired node's token was consumed at pairing —
            # handing it out again (and rendering it in the dashboard) kept
            # a live credential on screen forever. Paired nodes get the
            # command shape only; a re-pair requires delete + re-add or an
            # explicit rotate (which a paired node refuses).
            command = _installer_command(row, None, base_url=base)
            command.notes.insert(0, "This node is already paired — its "
                                 "one-time token is consumed and is no "
                                 "longer shown.")
            return command
        return _installer_command(
            row, token, base_url=base,
            expires_at=getattr(row, "registration_token_expires_at", None))

    if row.status == "connected":
        raise PermissionError(
            "this node is paired — rotating the token would orphan the pairing; "
            "delete and re-add the node instead")

    token = secrets.token_urlsafe(32)
    deadline = _token_deadline()

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is None:
            raise KeyError(node_id)
        current.registration_token_hash = hashlib.sha256(token.encode()).hexdigest()
        current.registration_token_enc = _seal_token(
            runtime, current.agent_identity or f"pending:{current.name}", token)
        current.registration_token_expires_at = deadline
        current.status = "pending"
        session.commit()
        session.refresh(current)
        session.expunge(current)
        return current

    row = await asyncio.to_thread(_persist(runtime, mutate))
    return _installer_command(row, token, rotated=True, base_url=base,
                              expires_at=deadline)


# --------------------------------------------------------------------------- #
# discovery + pairing
# --------------------------------------------------------------------------- #
async def discover(runtime, node_id: int, *, timeout: float = 8.0) -> Discovery:
    """Ask the node's info port who it is (read-only, unauthenticated)."""
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    try:
        info = await asyncio.to_thread(
            fetch_node_info, row.address, getattr(row, "api_port", 62051),
            timeout=timeout)
    except NodeClientError as exc:
        return Discovery(reachable=False, error=str(exc))

    fingerprint = _normalize_fingerprint(str(info.get("certificate_sha256") or ""))
    # f-nodedns-1: surface the IP behind a DOMAIN address (informational).
    resolved_ip = None
    try:
        infos = await asyncio.to_thread(
            socket.getaddrinfo, row.address, None,
            family=socket.AF_INET, type=socket.SOCK_STREAM)
        if infos:
            resolved_ip = infos[0][4][0]
    except Exception:  # noqa: BLE001 — informational only, never blocks
        resolved_ip = None
    return Discovery(
        reachable=True,
        node_id=info.get("node_id"),
        name=info.get("name"),
        agent_version=info.get("agent_version"),
        certificate_sha256=fingerprint,
        certificate_not_after=info.get("certificate_not_after"),
        registered=bool(info.get("registered")),
        pending_token=bool(info.get("pending_token")),
        control_plane_port=info.get("control_plane_port"),
        resolved_ip=resolved_ip,
        already_paired=bool(
            row.agent_identity and info.get("node_id") == row.agent_identity),
    )


async def pair(runtime, node_id: int, *, certificate_fingerprint: str,
               registration_token: str | None = None,
               node_id_hint: str | None = None,
               operator_confirmed: bool = False,
               token_authorized: bool = False) -> NodeView:
    """Pin the node's certificate and exchange the signing key.

    The fingerprint is verified against the certificate the node *actually*
    serves on the control plane (not merely against what the info port
    claims), then the one-time token is exchanged once.

    ``operator_confirmed`` marks a call where a human compared the
    fingerprint against the one the installer printed (the manual pair
    endpoint): the pin is then stored as the node's
    ``expected_certificate_fingerprint`` — the only fingerprint automatic
    reconnect is allowed to register against (bug hunt §1 H2).

    ``token_authorized`` marks the Nova-style automatic first pairing: no
    human compared anything, but the panel itself minted this node's
    token moments ago and it is still inside its lifetime — the token is
    the operator's authorisation. The token is verified panel-side
    (hash-bound to THIS node, unexpired) before it is ever sent, and the
    served certificate is stored as the expectation, so all later
    automatic re-pairing is held to the §1 H2 rule again.
    """
    from app.persistence.models import NodeModel

    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)

    fingerprint = _normalize_fingerprint(certificate_fingerprint)
    if len(fingerprint) != 64:
        raise ValueError("certificate fingerprint must be a 64-character hex SHA-256")

    token = registration_token or _row_token(runtime, row)
    if not token:
        raise ValueError(
            "no registration token is available — regenerate the installer "
            "command or paste the token manually")

    if token_authorized:
        # Verify BEFORE the token leaves for the node: it must be the very
        # token this panel minted for THIS node, still inside its window.
        # A foreign, stale or already-burned token pairs nothing.
        stored_hash = getattr(row, "registration_token_hash", "") or ""
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if not stored_hash or not secrets.compare_digest(digest, stored_hash):
            raise ValueError(
                "the registration token does not match the one this panel "
                "minted for this node")
        if _auto_pair_state(row) != "eligible":
            raise ValueError(
                "the registration token has expired — regenerate the "
                "installer command")

    try:
        certificate_pem, pinned = await asyncio.to_thread(
            fetch_pinned_certificate, row.address, row.port, fingerprint)
        client = ZagrosNodeClient(
            row.address, row.port, None, None, certificate_pem)
        registration = await asyncio.to_thread(
            client.register, row.panel_id or panel_id(runtime), token)
    except NodeClientError as exc:
        await _mark_error(runtime, node_id, str(exc))
        raise

    identity = str(registration["node_id"])
    if node_id_hint and identity != node_id_hint:
        # The operator pinned a certificate belonging to a different node.
        # Nothing was persisted, but the token is now burned on that node —
        # say so plainly instead of silently half-pairing.
        raise ValueError(
            f"the node answered with id '{identity}', not the expected "
            f"'{node_id_hint}' — it must be re-armed with a new token")

    signing_key = base64.b64decode(registration["signing_key"])
    if len(signing_key) != 32:
        raise NodeClientError("agent returned an invalid signing key")

    sealed = runtime.cipher.encrypt_json(
        {"signing_key": base64.b64encode(signing_key).decode("ascii")},
        aad=f"node-agent:{identity}")

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is None:
            raise KeyError(node_id)
        clash = session.scalar(select(NodeModel).where(
            NodeModel.agent_identity == identity, NodeModel.id != node_id))
        if clash is not None:
            raise ValueError(
                f"node identity {identity[:12]}… is already registered as "
                f"'{clash.name}'")
        current.agent_identity = identity
        current.agent_credentials_enc = sealed
        current.certificate_fingerprint = pinned
        if operator_confirmed or token_authorized:
            # The verified pin becomes the expectation automatic reconnect
            # checks against (§1 H2) — human-verified in the manual flow,
            # token-authorised in the automatic first pairing.
            current.expected_certificate_fingerprint = fingerprint
        current.agent_version = str(registration.get("agent_version") or "")
        current.status = "connected"
        current.last_seen = _now()
        current.last_error = None
        # The token is single-use: destroy every copy the panel holds.
        current.registration_token_hash = ""
        current.registration_token_enc = ""
        current.registration_token_expires_at = None
        settings = dict(current.settings_json or {})
        settings["certificate_pem"] = certificate_pem
        current.settings_json = settings
        session.commit()
        session.refresh(current)
        session.expunge(current)
        return current

    try:
        row = await asyncio.to_thread(_persist(runtime, mutate))
    except Exception as exc:
        # Registration was consumed remotely but could not be stored here.
        # Revoke the key we just received so no orphan authority remains.
        try:
            await asyncio.to_thread(
                ZagrosNodeClient(row.address, row.port, identity, signing_key,
                                 certificate_pem).revoke)
        except Exception:  # noqa: BLE001 — best effort, never mask the cause
            pass
        raise exc
    return _view(row)


def _audit_auto_pair(runtime, row) -> None:
    """Audit-trail entry for a scheduler/button-driven automatic pairing.

    Best-effort like the API layer's ``_audit``: a failed write must never
    fail the pairing that already succeeded.
    """
    try:
        from app.persistence.models import AuditLogModel

        with runtime.session_factory() as session:
            session.add(AuditLogModel(
                actor="system", action="nodes.auto_paired",
                target=str(getattr(row, "name", "") or "")[:64],
                detail_json={"node_id": int(row.id),
                             "via": "registration_token"}))
            session.commit()
    except Exception:  # noqa: BLE001 — never mask a completed pairing
        logger.debug("auto-pair audit write failed for node %s",
                     getattr(row, "id", "?"))


async def _live_node_row(runtime, token: str):
    """The pending node row a live registration token addresses, or None.

    The token's SHA-256 is the lookup key (the plaintext is never stored
    for searching). A token is live only while its node has not finished
    pairing and its auto-pair window is open — one rule shared by the
    bootstrap script and every bootstrap asset, so an unknown, expired,
    burned or already-paired token is indistinguishable everywhere.
    """
    from app.persistence.models import NodeModel

    if not token or len(token) < 16:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()

    def load():
        with runtime.session_factory() as session:
            row = session.execute(select(NodeModel).where(
                NodeModel.registration_token_hash == digest)).scalars().first()
            if row is not None:
                session.expunge(row)
            return row

    row = await asyncio.to_thread(load)
    if row is None or row.status == "connected":
        return None
    if _auto_pair_state(row) != "eligible":
        return None
    return row


async def bootstrap_asset(runtime, token: str, kind: str):
    """One panel-served install asset for a live registration token.

    Returns ``(content, media_type)`` or ``None`` when the token is not
    live or the asset is missing: the install path fails closed, exactly
    like the bootstrap script itself.
    """
    if kind not in NODE_ASSETS:
        return None
    if await _live_node_row(runtime, token) is None:
        return None
    content = _asset_bytes(kind)
    if content is None:
        return None
    return content, NODE_ASSETS[kind][1]


async def bootstrap_image(runtime, token: str):
    """Filesystem path of the prebuilt pinned agent image for a live
    registration token, else ``None`` (same live-token rule; streamed,
    never cached in RAM — it is hundreds of MB). The installer verifies
    NODE_AGENT_IMAGE_SHA256 before `docker load`, fail-closed, and falls
    back to the pinned source build if anything goes wrong."""
    if await _live_node_row(runtime, token) is None:
        return None
    return _prebuilt_image_path()


async def bootstrap_naive_core(runtime, token: str):
    """Filesystem path of the pinned NAIVE-track xray binary for a live
    registration token, else ``None``.

    The NAIVE track's binary is panel-served like every other onboarding
    asset (same live-token rule: unknown/expired/burned = not found), so
    a node install fetches the exact pinned artifact from its panel —
    the bytes are verified against the track's SHA-256 pin by the
    installer on the node side, fail-closed. Returned as a path (the
    binary is ~33 MB; the route streams it, nothing is cached in RAM).
    """
    if await _live_node_row(runtime, token) is None:
        return None
    from app.cores.drivers.xray.naive_track import naive_asset_path

    return naive_asset_path()


async def bootstrap_singbox_core(runtime, token: str):
    """Filesystem path of the panel-pinned vendored sing-box binary for
    a live registration token, else ``None`` (same live-token rule and
    SHA-256-pin verification on the node side as the NAIVE track)."""
    if await _live_node_row(runtime, token) is None:
        return None
    from app.cores.drivers.singbox.vendor_track import (
        VENDOR_DEFAULT_VERSION, vendor_asset_path)

    return vendor_asset_path(VENDOR_DEFAULT_VERSION)


async def bootstrap_script(runtime, token: str,
                           base_url: str | None = None) -> str | None:
    """The panel-served bootstrap for one live registration token.

    Addressed by the token itself (its SHA-256 is the lookup key — the
    plaintext is never stored for searching). Returns the shell script
    that runs the real installer with the node's arguments baked in, or
    ``None`` when the token is unknown, expired or already burned: a
    dead link and a never-existing one are indistinguishable.

    The script fetches the installer AND the pinned agent source from
    this panel's token-scoped asset URLs and builds the fork's own agent
    image (NODE_AGENT_IMAGE) on the node — nothing comes from upstream.
    """
    row = await _live_node_row(runtime, token)
    if row is None:
        return None
    base = await _panel_base(runtime, base_url)
    import shlex

    q = shlex.quote
    expires = row.registration_token_expires_at
    safe_name = "".join(c if c.isprintable() and c not in "\r\n" else "_"
                        for c in str(row.name))
    lines = [
        "#!/usr/bin/env bash",
        f"# Zagros node bootstrap for '{safe_name}' — generated by the panel.",
        "# The registration token below is single-use"
        + (f" and expires {expires.isoformat()}." if expires else "."),
        "# Pairing completes automatically once the agent is up.",
        "# The installer and the pinned agent source are served by the",
        "# panel itself — nothing is downloaded from upstream.",
        "set -euo pipefail",
        f"PANEL_BASE={q(base)}",
        'if [ -z "$PANEL_BASE" ]; then',
        '  echo "error: this script carries no panel address — regenerate'
        ' the command from the panel" >&2; exit 1',
        "fi",
        f"ASSETS=\"$PANEL_BASE/node-bootstrap/{token}\"",
        'TMP="$(mktemp -d)"; trap \'rm -rf "$TMP"\' EXIT',
        'echo "در حال نصب نود… (یک دستور، بقیه‌اش خودکار است)"',
        'curl -fsSL --retry 5 --retry-delay 2 "$ASSETS/install-node.sh"'
        ' -o "$TMP/install-node.sh"',
        'bash "$TMP/install-node.sh"'
        + (f' --agent-image-url "$ASSETS/agent-image.tar.gz"'
           f' --agent-image-sha256 {NODE_AGENT_IMAGE_SHA256}'
           if _prebuilt_image_path() is not None else '')
        + ' --agent-source-url "$ASSETS/agent-source.tar.gz"'
        ' --cli-url "$ASSETS/cli"'
        ' --accounting-url "$ASSETS/accounting-agent"'
        f" --image {NODE_AGENT_IMAGE}"
        f" --panel-id {q(str(row.panel_id or ''))}"
        f" --token {q(token)}"
        f" --name {q(str(row.name))}"
        f" --address {q(str(row.address))}"
        f" --port {int(row.port)}"
        f" --api-port {int(getattr(row, 'api_port', 62051) or 62051)}",
        "",
    ]
    return "\n".join(lines)


async def _mark_error(runtime, node_id: int, message: str) -> None:
    from app.persistence.models import NodeModel

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is not None:
            current.status = "error" if current.status == "connected" else current.status
            current.last_error = str(message)[:500]
            session.commit()
    await asyncio.to_thread(_persist(runtime, mutate))


# --------------------------------------------------------------------------- #
# live pairing status, in plain Persian
# --------------------------------------------------------------------------- #
def _fa_reason(error: str | None, *, port: int, api_port: int) -> tuple[str, str]:
    """(message_fa, hint_fa) for a raw node error — plain words, next step."""
    text = (error or "").lower()
    fw = (f"پورت‌های {port} و {api_port} (TCP) را در فایروال پنل ابری "
          "(مثل Lightsail/AWS) و فایروال خود سرور باز کن، بعد «دوباره چک کن» را بزن.")
    if "expired" in text:
        return ("توکن نصب تمام شده است.",
                "دستور جدید بساز (دکمهٔ توکن جدید) و همان یک دستور را دوباره روی نود اجرا کن.")
    if "different certificate" in text or "fingerprint" in text:
        return ("سرور نود یک گواهی متفاوت نشان می‌دهد؛ برای امنیت وصل نشدیم.",
                "اگر نود را تازه نصب کرده‌ای، توکن جدید بساز و دستور را دوباره اجرا کن؛ "
                "اگر این سرور مال تو نیست، آدرس نود را اصلاح کن.")
    if "no longer recognises" in text or "freshly installed" in text:
        return ("ایجنت نود تازه نصب شده و وصل قبلی را نمی‌شناسد.",
                "توکن جدید بساز و دستور تازه را روی نود اجرا کن.")
    if "not waiting for a registration" in text or "not waiting" in text:
        return ("ایجنت بالا آمده ولی منتظر توکن این پنل نیست.",
                "توکن جدید بساز و دستور تازه را روی نود اجرا کن (نصب دوباره خودکار و بی‌خطر است).")
    if any(k in text for k in ("timed out", "timeout", "unreachable",
                               "connection refused", "refused", "connect")):
        return ("پنل هنوز به ایجنت نود نمی‌رسد؛ یا دستور نصب هنوز روی نود "
                "اجرا/تمام نشده، یا فایروال راه را بسته است.", fw)
    if any(k in text for k in ("name or service", "nodename", "dns",
                               "getaddrinfo", "resolution")):
        return ("آدرس نود پیدا نمی‌شود (DNS/آدرس اشتباه است).",
                "آدرس نود را چک کن؛ IP مستقیم مطمئن‌تر است.")
    if "401" in text or "unauthorized" in text or "signature" in text:
        return ("ایجنت نود این پنل را قبول نمی‌کند (نسخه/توکن ناهماهنگ).",
                "توکن جدید بساز و دستور تازه را اجرا کن تا ایجنت هم‌نسخهٔ همین پنل نصب شود.")
    return ("وصل شدن نود کامل نشد.", fw + " اگر باز هم نشد، دستور را دوباره روی نود اجرا کن.")


async def pairing_status(runtime, node_id: int) -> PairingStatus:
    """One live probe + plain-Persian verdict for the dashboard dialog.

    Read-only: discovers the info port, never pairs/burns anything. The
    15 s sweep does the actual pairing; this only explains, live, where
    things stand and what the operator should do next.
    """
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    port = int(row.port)
    api_port = int(getattr(row, "api_port", 62051) or 62051)
    base = dict(node_id=int(row.id), status=row.status,
                firewall_ports=[port, api_port],
                token_expires_at=(row.registration_token_expires_at.isoformat()
                                  if getattr(row, "registration_token_expires_at", None)
                                  else None),
                agent_version=getattr(row, "agent_version", None),
                last_error=getattr(row, "last_error", None),
                checked_at=_now().isoformat())
    if row.status == "connected":
        return PairingStatus(
            stage="paired", reachable=True,
            message_fa="نود وصل شد ✅ حالا از صفحهٔ هسته‌ها می‌توانی رویش هسته نصب کنی.",
            hint_fa="", **base)
    if _auto_pair_state(row) == "expired":
        msg, hint = _fa_reason("token expired", port=port, api_port=api_port)
        return PairingStatus(stage="token_expired", reachable=False,
                             message_fa=msg, hint_fa=hint, **base)
    info = await discover(runtime, node_id, timeout=3.0)
    if not info.reachable:
        msg, hint = _fa_reason(info.error or getattr(row, "last_error", None),
                               port=port, api_port=api_port)
        return PairingStatus(stage="waiting_install", reachable=False,
                             message_fa=msg, hint_fa=hint, **base)
    base["agent_version"] = info.agent_version or base["agent_version"]
    if info.already_paired:
        return PairingStatus(
            stage="agent_up", reachable=True,
            message_fa="ایجنت بالا آمده و این پنل را می‌شناسد؛ وصل نهایی در حال انجام است…",
            hint_fa="چند ثانیه صبر کن؛ اگر ماند، «دوباره چک کن» را بزن.", **base)
    if not info.pending_token:
        msg, hint = _fa_reason("not waiting for a registration token",
                               port=port, api_port=api_port)
        return PairingStatus(stage="not_waiting", reachable=True,
                             message_fa=msg, hint_fa=hint, **base)
    return PairingStatus(
        stage="agent_up", reachable=True,
        message_fa="ایجنت نود بالا آمد ✅ پنل دارد خودش وصلش می‌کند…",
        hint_fa="کاری لازم نیست؛ معمولاً زیر ۱۵ ثانیه وصل می‌شود.", **base)


# --------------------------------------------------------------------------- #
# health / cores / lifecycle
# --------------------------------------------------------------------------- #
async def heartbeat(runtime, node_id: int) -> NodeView:
    """Verify the signing key end-to-end and refresh health + inventory."""
    from app.persistence.models import NodeModel

    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    client = _client(runtime, row)
    try:
        beat, health, cores = await asyncio.gather(
            asyncio.to_thread(client.heartbeat),
            asyncio.to_thread(client.health),
            asyncio.to_thread(client.cores),
        )
    except NodeClientError as exc:
        await _mark_error(runtime, node_id, str(exc))
        raise

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is None:
            raise KeyError(node_id)
        current.status = "connected"
        current.last_seen = _now()
        current.last_error = None
        current.agent_version = str(beat.get("agent_version") or current.agent_version or "")
        settings = dict(current.settings_json or {})
        settings["health"] = health
        settings["cores"] = cores
        current.settings_json = settings
        session.commit()
        session.refresh(current)
        session.expunge(current)
        return current

    row = await asyncio.to_thread(_persist(runtime, mutate))
    return _view(row)


async def node_cores(runtime, node_id: int, *,
                     allow_stale: bool = True) -> NodeCores:
    """Live inventory (installed + catalog), falling back to the last known."""
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    try:
        inventory = await asyncio.to_thread(_client(runtime, row).cores)
        inventory.setdefault("preview", {})
        return NodeCores(**inventory, stale=False)
    except NodeClientError as exc:
        cached = _settings(row).get("cores")
        if allow_stale and cached:
            return NodeCores(**cached, stale=True, error=str(exc))
        raise


async def core_settings(runtime, node_id: int, core_id: str) -> dict:
    """A core's effective settings on the node (secrets already masked)."""
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    return await asyncio.to_thread(_client(runtime, row).core_settings, core_id)


async def _flush_usage_before_node_op(runtime) -> None:
    """Best-effort usage flush before a destructive node operation.

    Interim node coverage for the tail-usage bug: node cores reset
    their counters on stop/restart/update and on document/account
    pushes, and node deltas are only collected by the 60 s recorder
    sweep. Unlike the local flush-and-hold gate this cannot hold the
    recorder lock across the remote operation (it may take minutes),
    so it only drains what exists now — bytes generated between the
    flush and the remote restart can still be lost. Skipped while
    the gate is disabled (boot reconnect/converge: local trackers
    have no restored baselines yet, a full pass would double-count)
    and inside an outer gate/pass (the pass lock is already held;
    record_once_locked would deadlock).
    """
    try:
        from app.platform.usage_recorder import (
            flush_gate_depth,
            flush_gate_enabled,
            record_once_locked,
        )

        if not flush_gate_enabled() or flush_gate_depth() > 0:
            return
        await record_once_locked(runtime)
    except Exception:  # noqa: BLE001 — best-effort, op must proceed
        logger.exception(
            "usage flush before node operation failed — proceeding "
            "anyway; uncollected node tail usage may be lost")


async def update_core_settings(runtime, node_id: int, core_id: str,
                               settings: dict) -> dict:
    """Patch a core's settings on the node.

    The node re-validates every value against the driver's own schema and
    refuses paths outside the core root, so the panel cannot be used to
    smuggle a setting the driver would not accept locally.
    """
    if not isinstance(settings, dict) or not settings:
        raise ValueError("no settings supplied")
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    await _flush_usage_before_node_op(runtime)
    return await asyncio.to_thread(
        _client(runtime, row).apply_settings, core_id, settings)


async def core_lifecycle(runtime, node_id: int, core_id: str, *, action: str,
                         settings: dict | None = None, purge: bool = False,
                         force: bool = False, version: str | None = None,
                         start_after: bool = True) -> dict:
    if action not in NODE_ACTIONS:
        raise ValueError(f"action must be one of {list(NODE_ACTIONS)}")
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    if version and action not in ("install", "update"):
        raise ValueError(
            "a version can only be pinned when installing or updating; "
            f"'{action}' does not install anything")
    # The agent pins a release through the driver's own settings, so a version
    # is just one more setting — no protocol change, and cores that do not
    # understand it simply keep their own default.
    effective = dict(settings or {})
    if version:
        effective["release_version"] = str(version)
    if action in ("stop", "restart", "uninstall", "update"):
        await _flush_usage_before_node_op(runtime)
    result = await asyncio.to_thread(
        _client(runtime, row).lifecycle, core_id, action, settings=effective,
        purge=purge, force=force)
    # A freshly installed core owns no listeners yet: push this panel's
    # configuration before it can serve.  ``start_after`` is the ONE lifecycle
    # decision for the whole install flow — the dashboard must not send a
    # second start after convergence has already started the core.
    if action in ("install", "update"):
        if start_after:
            try:
                result["convergence"] = await converge_node(
                    runtime, node_id, core_ids=[core_id])
            except Exception as exc:  # noqa: BLE001 — the action itself succeeded
                result["convergence"] = {"errors": [str(exc)]}
        else:
            try:
                synced = await sync_node(runtime, node_id, core_ids=[core_id])
            except Exception as exc:  # noqa: BLE001 — the action itself succeeded
                result["convergence"] = {"started": [], "errors": [f"sync: {exc}"]}
            else:
                result["convergence"] = {
                    "synced": synced.model_dump(mode="json"),
                    "started": [],
                    "errors": list(synced.errors or []),
                }
    # Refresh the cached inventory so the UI reflects the change immediately.
    try:
        await heartbeat(runtime, node_id)
    except Exception:  # noqa: BLE001 — the action itself already succeeded
        pass
    return result


async def core_versions(runtime, node_id: int, core_id: str,
                        limit: int = 10) -> dict:
    """Upstream release tags a core on this node can be pinned to.

    The node's drivers are a vendored copy of the panel's, so the panel knows
    the release feed of every core the node can install — including ones the
    master itself does not run. The list is advisory: applying it is a normal
    install/update with a version pin.
    """
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    try:
        from app.cores.releases import NoReleaseFeed, recent_releases

        payload = await recent_releases(core_id, limit=limit)
    except KeyError:
        raise KeyError(f"core '{core_id}' is not known to this panel") from None
    except NoReleaseFeed as exc:
        raise ValueError(str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - upstream is a network call
        raise ConnectionError(f"could not read the release list: {exc}") from exc
    return {"node_id": node_id, **payload}


async def core_logs(runtime, node_id: int, core_id: str, tail: int = 200) -> dict:
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    return await asyncio.to_thread(
        _client(runtime, row).core_logs, core_id, max(1, min(tail, 2000)))


# --------------------------------------------------------------------------- #
# configuration sync (so clients can connect through the node's address)
# --------------------------------------------------------------------------- #
async def _master_document(runtime, core_id: str) -> dict | None:
    """The master's authoritative config document for one core.

    Cores whose configuration still lives in their own file (xray reads the
    mounted ``XRAY_JSON``) expose it through ``export_config_document()``.
    Reading it directly — instead of through ``studio.get_document`` — keeps
    the sync read-only: it must not seed the Studio store as a side effect of
    a sync, because that would silently change what the Studio page edits.
    """
    if core_id == LEGACY_CORE_ID:
        return _xray_document_with_accounts()
    document = await runtime.studio_store.get_document(core_id)
    if (document or {}).get("inbounds"):
        return document
    try:
        driver = runtime.core_manager.get(core_id)
    except Exception:  # noqa: BLE001 — driver missing = nothing to push
        return document or None
    export = getattr(driver, "export_config_document", None)
    if not callable(export):
        return document or None
    try:
        seeded = export()
    except Exception:  # noqa: BLE001 — a broken core must not abort the sync
        return document or None
    return seeded if isinstance(seeded, dict) else (document or None)


def _xray_document_with_accounts() -> dict | None:
    """The master's xray config **including its database users**.

    xray is the one core whose accounts live inside its configuration file
    (as inbound ``clients``), not in the platform account table — it is still
    governed by the legacy proxy stack. Pushing the bare config would give
    the node correct inbounds with an empty client list, which is exactly the
    failure "the master connects, the node does not": the node would simply
    not recognise the user's credential.

    ``include_db_users()`` is a copy, so the running master config is never
    mutated here.
    """
    try:
        from app import xray as _xray

        config = _xray.config.include_db_users()
        document = json.loads(config.to_json())
    except Exception:  # noqa: BLE001 — legacy stack unavailable: report honestly
        return None
    if isinstance(document, dict):
        _strip_master_routing_artifacts(document)
    return document if isinstance(document, dict) else None


def _strip_master_routing_artifacts(document: dict) -> None:
    """Remove master-LOCAL routing artifacts from a node-bound document.

    ``include_db_users`` merges the master's deployed routing state (managed
    rules + outbounds). Those artifacts are master-local BY CONSTRUCTION:
    a policy-decorated outbound points at the master's own loopback domain
    gateway, which does not exist on a node. Nodes build their routing
    through the policy plane instead — shipping these copies made the node
    route into a dead socks port (traffic silently blocked after a sync).
    Per-user bandwidth marks (``zg-bw-*``) are NOT managed artifacts and
    stay. The API control-plane rule is re-added by the node's runtime
    wrapper, so dropping master copies here is safe.
    """
    try:
        from app.xray import managed as xray_managed

        state = xray_managed.load()
    except Exception:  # noqa: BLE001 — degrade to an unfiltered document
        state = {}

    def _fp(item) -> str:
        return json.dumps(item, sort_keys=True, ensure_ascii=False)

    managed_rules = [r for r in (state.get("rules") or []) if isinstance(r, dict)]
    managed_outbounds = [o for o in (state.get("outbounds") or [])
                         if isinstance(o, dict)]
    managed_rule_fps = {_fp(r) for r in managed_rules}
    managed_tags = {str(o.get("tag")) for o in managed_outbounds}
    managed_out_fps = {_fp(o) for o in managed_outbounds}

    routing = document.get("routing") or {}
    rules = routing.get("rules")
    if isinstance(rules, list) and managed_rule_fps:
        routing["rules"] = [r for r in rules if _fp(r) not in managed_rule_fps]

    outbounds = document.get("outbounds")
    if isinstance(outbounds, list):
        cleaned = []
        for ob in outbounds:
            if not isinstance(ob, dict):
                continue
            tag = str(ob.get("tag") or "")
            if any(str(key).startswith("_policy_") for key in ob):
                continue                       # master-local domain gateway
            if _fp(ob) in managed_out_fps or tag in managed_tags:
                continue                       # travels via the policy plane
            cleaned.append(ob)
        document["outbounds"] = cleaned or [
            {"protocol": "freedom", "tag": "DIRECT"}]


_NODE_MATERIAL_PREFIX = "zagros-material://"
_NODE_TLS_FILE_LIMIT = 32
_NODE_TLS_ITEM_BYTES = 128 * 1024
_NODE_TLS_TOTAL_BYTES = 2 * 1024 * 1024


def _node_inbound_payload(core_id: str, document: dict) -> tuple[dict, dict[str, str]]:
    """Return a node-safe copy of a core document and its sealed file material.

    Native Xray TLS listeners refer to certificate files by absolute path.
    Copying that JSON to another host used to copy the master's path verbatim,
    leaving node Xray to die with ``no such file or directory``.  Replace each
    pair with an opaque transport reference and send the PEM alongside the
    signed, certificate-pinned request.  The node resolves the reference into
    its own confined Xray cert directory; it never honours a panel-supplied
    destination path.
    """
    if core_id != LEGACY_CORE_ID:
        return document, {}

    prepared = copy.deepcopy(document)
    material: dict[str, str] = {}
    total = 0
    used: set[str] = set()
    for inbound_index, inbound in enumerate(prepared.get("inbounds") or []):
        if not isinstance(inbound, dict):
            continue
        stream = inbound.get("streamSettings") or {}
        tls = stream.get("tlsSettings") or {}
        certificates = tls.get("certificates") or []
        if not isinstance(certificates, list):
            continue
        tag = re.sub(r"[^A-Za-z0-9_.-]+", "_",
                     str(inbound.get("tag") or f"inbound-{inbound_index}"))
        tag = (tag.strip("._-") or f"inbound-{inbound_index}")[:64]
        for cert_index, pair in enumerate(certificates):
            if not isinstance(pair, dict):
                continue
            cert_path = pair.get("certificateFile")
            key_path = pair.get("keyFile")
            if not cert_path and not key_path:
                continue  # inline Xray certificate arrays need no host file
            if not cert_path or not key_path:
                raise ValueError(
                    f"xray TLS inbound '{tag}' must reference both a certificate "
                    "file and a private-key file")
            if (str(cert_path).startswith(_NODE_MATERIAL_PREFIX)
                    or str(key_path).startswith(_NODE_MATERIAL_PREFIX)):
                raise ValueError("reserved node TLS material reference in master config")
            if len(material) + 2 > _NODE_TLS_FILE_LIMIT:
                raise ValueError("xray node sync carries too many TLS certificate files")
            try:
                cert_raw = Path(str(cert_path)).read_bytes()
                key_raw = Path(str(key_path)).read_bytes()
            except OSError as exc:
                raise ValueError(
                    f"xray TLS inbound '{tag}' cannot read its certificate pair: {exc}") from exc
            if (len(cert_raw) > _NODE_TLS_ITEM_BYTES
                    or len(key_raw) > _NODE_TLS_ITEM_BYTES):
                raise ValueError(
                    f"xray TLS inbound '{tag}' certificate material is too large")
            total += len(cert_raw) + len(key_raw)
            if total > _NODE_TLS_TOTAL_BYTES:
                raise ValueError("xray node sync TLS material exceeds 2 MiB")
            try:
                cert_pem, key_pem = cert_raw.decode("utf-8"), key_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    f"xray TLS inbound '{tag}' certificate pair is not PEM text") from exc
            from app.studio.certs import CertificateError, validate_pem_pair

            try:
                validate_pem_pair(cert_pem, key_pem,
                                  context=f"xray TLS inbound '{tag}'")
            except CertificateError as exc:
                raise ValueError(str(exc)) from exc

            stem = tag if cert_index == 0 else f"{tag}-{cert_index + 1}"
            candidate, serial = stem, 2
            while candidate in used:
                candidate, serial = f"{stem}-{serial}", serial + 1
            used.add(candidate)
            cert_name, key_name = f"{candidate}.crt", f"{candidate}.key"
            material[cert_name] = cert_pem
            material[key_name] = key_pem
            pair["certificateFile"] = _NODE_MATERIAL_PREFIX + cert_name
            pair["keyFile"] = _NODE_MATERIAL_PREFIX + key_name
    return prepared, material


def _core_accounts(runtime, core_id: str) -> list[dict] | None:
    """Every live account the master holds for one core (credentials included).

    Secrets are decrypted here — the panel is the only side that owns the
    master key — and travel to the node inside the signed TLS channel.
    """
    try:
        rows = runtime.users.accounts_of_core(core_id)
    except Exception:  # noqa: BLE001 — a core may have no account table yet
        return None  # unknown, NOT empty: never revoke accounts on a read error
    accounts: list[dict] = []
    for row in rows:
        accounts.append({
            "user_id": int(row["user_id"]),
            "username": str(row.get("username") or row["account_id"]),
            "account_id": str(row["account_id"]),
            "protocol": str(row.get("protocol") or ""),
            "enabled": bool(row.get("enabled", True)),
            "settings": dict(row.get("settings") or {}),
        })
    return accounts


async def _push_identity(runtime, client, core_id: str,
                         result: "SyncResult") -> list[str] | None:
    """Hand the master's server identity to a node (best-effort).

    Returns the applied material names, or ``None`` when there was nothing
    to federate. A failure is recorded on ``result`` and never aborts the
    rest of the sync: an outdated identity is a client-trust problem, while
    a cancelled sync would leave the node serving stale inbounds.
    """
    exporter = getattr(runtime.core_manager.get(core_id), "export_identity", None)
    if not callable(exporter):
        return None
    try:
        material = await asyncio.to_thread(exporter)
    except Exception as exc:  # noqa: BLE001 — per-core isolation
        result.errors.append(f"{core_id}: identity could not be read: {exc}")
        return None
    if not material:
        return None
    try:
        response = await asyncio.to_thread(client.apply_identity, core_id, material)
    except NodeClientError as exc:
        result.errors.append(f"{core_id} identity: {exc}")
        return None
    applied = response.get("applied") or []
    return list(applied)


def _clients(inbound: dict) -> int:
    """How many accounts one xray inbound carries (they live in the document)."""
    settings = inbound.get("settings") or {}
    return len(settings.get("clients") or inbound.get("clients") or [])


def _accounts_digest(payload: object) -> str:
    """Fingerprint of one core's accounts, so a push can be skipped."""
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def _account_payload(runtime, core_id: str):
    """This core's accounts as the panel has them right now.

    ``None`` means *unknown*, not empty — a read failure must never be
    mistaken for "there are no users", which would revoke everyone on the
    node.
    """
    if core_id == LEGACY_CORE_ID:
        return _xray_document_with_accounts()
    return _core_accounts(runtime, core_id)


async def _push_core_accounts(runtime, client, core_id: str, *,
                              payload, apply: bool,
                              xray_tls_material: bool = False,
                              ) -> tuple[int | None, str | None]:
    """Move one core's accounts onto a node. Returns ``(count, error)``.

    xray carries its users inside the configuration document; every other
    core keeps them in the platform account table and reconciles them
    explicitly. ``apply=False`` counts without sending (used by a full sync,
    which has already applied the document itself).
    """
    if core_id == LEGACY_CORE_ID:
        if not payload or not (payload.get("inbounds") or []):
            return None, None
        if apply:
            document, material = await asyncio.to_thread(
                _node_inbound_payload, core_id, payload)
            if material and not xray_tls_material:
                return None, (
                    "node agent does not advertise secure Xray TLS material "
                    "sync — update the node before applying this TLS document")
            await asyncio.to_thread(
                client.apply_inbounds, core_id, document, material=material)
        return (sum(_clients(inbound) for inbound in (payload.get("inbounds") or [])
                    if isinstance(inbound, dict)), None)
    if payload is None:
        return None, ("accounts could not be read from the panel database "
                      "— left untouched on the node")
    if apply:
        synced = await asyncio.to_thread(client.apply_accounts, core_id, payload)
        return synced.get("count", len(payload)), None
    return len(payload), None


def _accounts_digest_map(row) -> dict[str, str]:
    settings = dict(getattr(row, "settings_json", None) or {})
    stored = settings.get("accounts_digest") or {}
    return dict(stored) if isinstance(stored, dict) else {}


def _store_accounts_digests(runtime, node_id: int, digests: dict[str, str]) -> None:
    """Remember what a node already has, so the next pass can skip it."""
    if not digests:
        return
    from app.persistence.models import NodeModel

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is None:
            return
        settings = dict(current.settings_json or {})
        merged = dict(settings.get("accounts_digest") or {})
        merged.update(digests)
        settings["accounts_digest"] = merged
        current.settings_json = settings
        session.commit()

    try:
        _persist(runtime, mutate)()
    except Exception as exc:  # noqa: BLE001 — bookkeeping must never fail a push
        logger.debug("node accounts: cannot record digests: %s", exc)


# --------------------------------------------------------------------------- #
# node-side listener overrides — never silently revert a working listener
# --------------------------------------------------------------------------- #
def _listener_map(rows) -> dict[str, dict]:
    """{tag: {port, listen}} for inbound/listener rows that expose both."""
    out: dict[str, dict] = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        tag = str(row.get("tag") or "").strip()
        port = row.get("port")
        if not tag or port is None:
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        listen = row.get("listen")
        out[tag] = {"port": port,
                    "listen": str(listen) if listen else None}
    return out


def _document_listeners(document: dict) -> dict[str, dict]:
    return _listener_map((document or {}).get("inbounds"))


def _settings_listeners(settings: dict) -> dict[str, dict]:
    settings = settings or {}
    rows = settings.get("listeners") or settings.get("inbounds") or []
    return _listener_map(rows)


def _node_listener_state(row) -> dict[str, dict]:
    settings = dict(getattr(row, "settings_json", None) or {})
    stored = settings.get("listener_state") or {}
    return dict(stored) if isinstance(stored, dict) else {}


def _store_node_listener_state(runtime, node_id: int,
                               states: dict[str, dict]) -> None:
    """Remember the listener map last pushed to a node, per core.

    This is the baseline that tells a node-side edit (node != baseline
    and node != master) apart from ordinary convergence (node ==
    baseline, master moved). Bookkeeping only — never fails a push.
    """
    if not states:
        return
    from app.persistence.models import NodeModel

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is None:
            return
        settings = dict(current.settings_json or {})
        merged = dict(settings.get("listener_state") or {})
        merged.update(states)
        settings["listener_state"] = merged
        current.settings_json = settings
        session.commit()

    try:
        _persist(runtime, mutate)()
    except Exception as exc:  # noqa: BLE001 — bookkeeping must never fail a push
        logger.debug("node listener state: cannot record: %s", exc)


def _preserve_node_overrides(core_id: str, document: dict,
                             node_listeners: dict[str, dict],
                             baseline: dict[str, dict],
                             ) -> list[dict]:
    """Merge node-side port/listen overrides into the pushed document.

    An override is a listener whose node value differs from BOTH the
    master document and the last-pushed baseline — i.e. someone changed
    it on the node itself (e.g. OpenVPN bound to node-IP:53 while the
    master says 53054). Reverting it silently would break a working
    listener, so the node value is preserved in the pushed copy and
    reported loudly; the operator reconciles by editing the master
    document or forcing the sync. Returns the preserved overrides.
    """
    master = _document_listeners(document)
    preserved: list[dict] = []
    for inbound in document.get("inbounds") or []:
        if not isinstance(inbound, dict):
            continue
        tag = str(inbound.get("tag") or "").strip()
        node_value = node_listeners.get(tag)
        master_value = master.get(tag)
        if not node_value or not master_value:
            continue
        if node_value == master_value:
            continue
        if node_value == (baseline or {}).get(tag):
            continue  # ordinary convergence: the master moved, node follows
        preserved.append({
            "core_id": core_id, "tag": tag,
            "node": node_value, "master": master_value,
        })
        inbound["port"] = node_value["port"]
        if node_value.get("listen"):
            inbound["listen"] = node_value["listen"]
    return preserved


async def push_node_accounts(runtime, node_id: int, *,
                             core_ids: list[str] | None = None,
                             force: bool = False) -> dict:
    """Re-send ONLY the accounts to one node.

    The other half of a sync (server identity, inbound layout, hosts) does not
    change when a user is added, edited or removed — the accounts do. Keeping
    this separate means "a new user can connect through the node" does not
    wait for, or pay for, a full convergence pass.
    """
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    client = _client(runtime, row)
    inventory = await asyncio.to_thread(client.cores)
    installed = dict(inventory.get("installed") or {})
    features = dict(inventory.get("features") or {})
    supports_xray_tls_material = bool(features.get("xray_tls_material"))
    master_cores = set(runtime.core_manager.list_cores())

    result: dict[str, Any] = {"node_id": node_id, "pushed": [], "skipped": [],
                              "errors": []}
    wanted = sorted(installed if core_ids is None
                    else [c for c in installed if c in set(core_ids or ())])
    known = _accounts_digest_map(row)
    digests: dict[str, str] = {}

    for core_id in wanted:
        if core_id not in master_cores:
            result["skipped"].append({"core_id": core_id,
                                      "reason": "core is not installed on the master"})
            continue
        payload = _account_payload(runtime, core_id)
        if payload is None:
            result["errors"].append(
                f"{core_id}: accounts could not be read from the panel "
                "database — left untouched on the node")
            continue
        digest = _accounts_digest(payload)
        if not force and known.get(core_id) == digest:
            result["skipped"].append({"core_id": core_id,
                                      "reason": "accounts unchanged"})
            digests[core_id] = digest
            continue
        try:
            count, error = await _push_core_accounts(
                runtime, client, core_id, payload=payload, apply=True,
                xray_tls_material=supports_xray_tls_material)
        except NodeClientError as exc:
            result["errors"].append(f"{core_id}: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001 — one core never blocks another
            result["errors"].append(f"{core_id}: {exc}")
            continue
        if error:
            result["errors"].append(f"{core_id}: {error}")
            continue
        digests[core_id] = digest
        result["pushed"].append({"core_id": core_id, "accounts": count})

    _store_accounts_digests(runtime, node_id, digests)
    return result


def schedule_accounts_fanout(runtime, *, core_ids: list[str] | None = None) -> None:
    """Push accounts to the nodes in the background — never block a request.

    Called right after a user was created, edited or removed so "the config
    they just downloaded" works immediately; the periodic sweep remains the
    safety net for every path that does not call this.
    """
    def _run() -> None:
        try:
            asyncio.run(fanout_accounts(runtime, core_ids=core_ids, force=True))
        except Exception as exc:  # noqa: BLE001 — a fan-out must never raise
            logger.debug("node accounts fan-out failed: %s", exc)

    threading.Thread(target=_run, name="node-accounts-fanout", daemon=True).start()


async def fanout_accounts(runtime, *, core_ids: list[str] | None = None,
                          force: bool = False) -> dict:
    """Send the current account set to every paired node.

    Every path that can change a user — creation, edit, deletion, expiry, a
    device limit cutting someone off — ends here, so no call site has to
    remember to tell a node about it.
    """
    pushed: list[dict] = []
    errors: list[str] = []
    for row in paired_nodes(runtime):
        try:
            outcome = await push_node_accounts(
                runtime, int(row.id), core_ids=core_ids, force=force)
        except Exception as exc:  # noqa: BLE001 — one node never blocks another
            errors.append(f"node {row.id}: {exc}")
            continue
        if outcome.get("pushed"):
            pushed.append({"node_id": int(row.id),
                           "pushed": outcome["pushed"]})
        errors.extend(str(item) for item in outcome.get("errors") or [])
    return {"pushed": pushed, "errors": errors}


def outbounds_for_node(outbounds: list, node_rules: list,
                       node_id: int) -> list:
    """f-noderouting-2 phase B: the outbound profiles ONE node receives.

    Enabled profiles whose ``nodes`` scope reaches this node, plus every
    enabled profile one of this node's rules references (a rule must never
    arrive pointing at an absent outbound; gaps are reported by the caller).
    """
    referenced = {str(r.outbound) for r in node_rules if r.outbound}
    return [
        o for o in outbounds
        if o.enabled and (not o.nodes
                          or int(node_id) in {int(n) for n in o.nodes}
                          or str(o.name) in referenced)
    ]


async def _push_policy(runtime, client, row, result: "SyncResult", *,
                       features: dict) -> dict[str, Any] | None:
    """Push the node's policy plane (f-noderouting-2, phase A).

    The FULL desired state — every enabled rule whose scope reaches this
    node plus every enabled outbound profile (credentials included; the
    signed channel already carries identity secrets) — so apply == reconcile
    and a rule deleted on the master disappears from the node on the next
    sync. Agents without the ``policy_routing`` feature are skipped with a
    note: the master stays the node's default egress, honest and direct.
    """
    if not features.get("policy_routing"):
        result.notes.append(
            "policy routing: node agent predates the feature — routing rules "
            "are NOT enforced on this node; update the node agent")
        return None
    from app.cores.outbounds import OUTBOUNDS_KV_KEY
    from app.cores.outbounds.repository import OutboundSecretCodec
    from app.cores.routing import RULES_KV_KEY
    from app.cores.routing.model import RoutingRule, effective_rules_for_node

    raw_rules = await runtime.kv.get_value(RULES_KV_KEY) or []
    rules = [RoutingRule.model_validate(item) for item in raw_rules]
    node_rules = effective_rules_for_node(rules, int(row.id))
    raw_outbounds = await runtime.kv.get_value(OUTBOUNDS_KV_KEY)
    outbounds = OutboundSecretCodec(runtime.cipher).decode(raw_outbounds)
    # f-noderouting-2 phase B: a profile pinned to OTHER nodes never lands
    # here. Referenced profiles always travel (a rule must never arrive
    # pointing at an absent outbound — the note below still reports gaps).
    enabled = outbounds_for_node(outbounds, node_rules, int(row.id))
    referenced = {r.outbound for r in node_rules if r.outbound}
    payload = {
        "outbounds": [o.model_dump(mode="json") for o in enabled],
        "rules": [r.model_dump(mode="json") for r in node_rules],
    }
    summary = await asyncio.to_thread(client.apply_policy, payload)
    summary["pushed"] = True
    summary["rules"] = len(node_rules)
    summary["outbounds"] = len(enabled)
    missing = sorted(referenced - {o.name for o in enabled})
    if missing:
        summary["notes"] = (summary.get("notes") or [])
        summary["notes"].append(
            f"rule(s) reference outbounds that are disabled or missing: "
            f"{', '.join(missing)}")
    return summary


async def fanout_policy(runtime, node_ids: list[int] | None = None) -> dict[str, Any]:
    """Push the current rule set to every paired node that supports it.

    Called after a Routing-page deployment so a saved rule reaches nodes
    immediately (not just on the next full sync). Per-node isolation: one
    unreachable node never blocks the others.
    """
    summary: dict[str, Any] = {"pushed": [], "skipped": [], "errors": []}
    for row in await asyncio.to_thread(paired_nodes, runtime):
        if node_ids is not None and int(row.id) not in set(node_ids):
            continue
        try:
            client = _client(runtime, row)
            inventory = await asyncio.to_thread(client.cores)
            result = SyncResult(node_id=int(row.id))
            outcome = await _push_policy(runtime, client, row, result,
                                         features=dict(inventory.get("features") or {}))
            if outcome is None:
                summary["skipped"].append({"node_id": int(row.id)})
            else:
                summary["pushed"].append({"node_id": int(row.id),
                                          "rules": outcome.get("rules")})
        except Exception as exc:  # noqa: BLE001 — isolation per node
            summary["errors"].append({"node_id": int(row.id),
                                      "error": str(exc)[:200]})
    return summary


async def sync_node(runtime, node_id: int, *,
                    core_ids: list[str] | None = None,
                    force: bool = False) -> SyncResult:
    """Push this panel's desired inbound state to every core on the node.

    ``core_ids`` narrows the pass to a subset (used right after one core was
    installed, so the node converges without waiting for a manual sync).

    Node-side listener edits (port/listen changed on the node itself)
    are preserved and reported in ``result.notes`` — a sync must never
    silently revert a working listener. ``force=True`` is the explicit
    escape hatch: the master document wins and the overwrite is noted.

    Two halves, because "a client can connect via the node" needs both:

    1. **identity** — the master's server identity (CA, server keypair,
       IPsec PSK) is handed to the node, so a profile keeps authenticating
       the server when its address is switched to the node;
    2. **config** — each core's Config Studio document is applied on the
       node, so the node serves the same inbounds as the master;
    3. **accounts** — the users themselves (xray carries them inside the
       document; every other core needs them reconciled explicitly);
    4. **hosts** — the node's address is registered as a Host on those
       inbounds, so subscriptions can be issued against the node IP.
    """
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    await _flush_usage_before_node_op(runtime)
    client = _client(runtime, row)
    inventory = await asyncio.to_thread(client.cores)
    installed = dict(inventory.get("installed") or {})
    features = dict(inventory.get("features") or {})
    supports_xray_tls_material = bool(features.get("xray_tls_material"))
    master_cores = set(runtime.core_manager.list_cores())

    result = SyncResult(node_id=node_id)
    _pending_digests: dict[str, str] = {}
    _pending_listener_states: dict[str, dict] = {}
    wanted = sorted(installed if core_ids is None
                    else [c for c in installed if c in set(core_ids or ())])
    for core_id in wanted:
        if core_id not in master_cores:
            result.skipped.append({"core_id": core_id,
                                   "reason": "core is not installed on the master"})
            continue
        try:
            document = await _master_document(runtime, core_id)
        except Exception as exc:  # noqa: BLE001 — per-core isolation
            result.errors.append(f"{core_id}: cannot read its configuration: {exc}")
            continue
        if not document or not (document.get("inbounds") or []):
            result.skipped.append({"core_id": core_id,
                                   "reason": "no inbounds configured on the master"})
            continue
        # Placement: only inbounds targeted at THIS node travel. When
        # filtering empties the list the empty document is still pushed
        # (below) so the node removes listeners it used to serve — the
        # skip above stays reserved for "nothing configured at all".
        from app.platform import inbound_targets

        document = inbound_targets.filter_document_for(
            runtime.session_factory, document, core_id, str(node_id))
        if not (document.get("inbounds") or []):
            result.notes.append(
                f"{core_id}: no inbounds placed on this node — pushing an "
                "empty document so the node removes its listeners")
        # Pin listener-bound identity (server key, AWG parameters) into
        # the node-bound document copy: identity material alone cannot
        # land on a node that has no such listener yet, and a fresh node
        # would otherwise mint its own identity on first apply.
        try:
            driver = runtime.core_manager.get(core_id)
        except Exception:  # noqa: BLE001 — listed but not loaded: nothing to pin
            driver = None
        if driver is not None:
            try:
                document = await asyncio.to_thread(
                    driver.node_sync_document, document)
            except Exception as exc:  # noqa: BLE001 — per-core isolation
                result.errors.append(
                    f"{core_id}: cannot pin identity into the sync "
                    f"document: {exc}")
                continue
        # Node-side listener overrides: read what the node actually
        # serves before overwriting it. A port/listen changed on the
        # node itself is preserved (and reported) instead of silently
        # reverted; force=True makes the master win, also reported.
        overrides: list[dict] = []
        try:
            node_settings = await asyncio.to_thread(
                client.core_settings, core_id)
            node_listeners = _settings_listeners(
                (node_settings or {}).get("settings") or node_settings)
        except Exception as exc:  # noqa: BLE001 — per-core isolation
            node_listeners = {}
            result.notes.append(
                f"{core_id}: could not read the node's current listeners "
                f"({exc}); syncing the master document as-is")
        if node_listeners:
            baseline = _node_listener_state(row).get(core_id) or {}
            if force:
                # Report every differing listener: after a preserved
                # override the baseline EQUALS the node value, so a
                # baseline comparison would hide exactly the overwrite
                # the operator forced.
                master_listeners = _document_listeners(document)
                overwritten = [
                    tag for tag, value in node_listeners.items()
                    if tag in master_listeners
                    and value != master_listeners[tag]]
                for tag in overwritten:
                    result.notes.append(
                        f"{core_id} inbound '{tag}': node-side listener "
                        f"override {node_listeners[tag]} overwritten by "
                        f"the master document (forced sync)")
            else:
                overrides = _preserve_node_overrides(
                    core_id, document, node_listeners, baseline)
                for override in overrides:
                    result.notes.append(
                        f"{core_id} inbound '{override['tag']}': node-side "
                        f"listener override preserved "
                        f"(node {override['node']} vs master "
                        f"{override['master']}) — edit the master document "
                        f"to reconcile, or force the sync to overwrite")
        # Identity first: the node must own the master's server material
        # BEFORE it applies listeners, or it would serve a locally generated
        # CA / keypair that no existing profile trusts.
        identity_applied = await _push_identity(runtime, client, core_id, result)

        try:
            node_document, material = await asyncio.to_thread(
                _node_inbound_payload, core_id, document)
            if material and not supports_xray_tls_material:
                result.errors.append(
                    f"{core_id}: node agent does not advertise secure Xray TLS "
                    "material sync — update the node before applying this TLS document")
                continue
            applied = await asyncio.to_thread(
                client.apply_inbounds, core_id, node_document, material=material)
        except (NodeClientError, ValueError) as exc:
            result.errors.append(f"{core_id}: {exc}")
            continue
        pushed: dict[str, Any] = {
            "core_id": core_id,
            "inbound_count": applied.get("inbound_count", 0),
        }
        if identity_applied is not None:
            pushed["identity"] = identity_applied
        if overrides:
            pushed["overrides_preserved"] = overrides
        # Baseline for the next pass: exactly what was pushed (post-merge),
        # so a later node-side edit is distinguishable from convergence.
        _pending_listener_states[core_id] = _document_listeners(document)
        # Accounts: the other half of "a config that points at the node
        # actually connects". xray carries its users inside the document that
        # was just applied; every other core keeps them in the platform
        # account table and needs them reconciled explicitly.
        # xray's users travel inside the document that was just applied; every
        # other core keeps them in the account table and reconciles them here.
        payload = (document if core_id == LEGACY_CORE_ID
                   else await asyncio.to_thread(_core_accounts, runtime, core_id))
        count, account_error = await _push_core_accounts(
            runtime, client, core_id, payload=payload,
            apply=(core_id != LEGACY_CORE_ID))
        if account_error:
            result.errors.append(f"{core_id} accounts: {account_error}")
        else:
            if count is not None:
                pushed["accounts"] = count
            if payload is not None:
                _pending_digests[core_id] = _accounts_digest(payload)
        result.pushed.append(pushed)

    if row.add_as_new_host:
        try:
            result.hosts = await _add_node_hosts(runtime, row, wanted)
        except Exception as exc:  # noqa: BLE001 — config push already succeeded
            result.errors.append(f"hosts: {exc}")
    else:
        # f-nodehosts-1: an empty hosts list must never look like a silent
        # failure — say why nothing was added.
        result.notes.append(
            "add-as-new-host is off for this node — the node address was "
            "not registered as a Host (enable it in edit node)")

    # f-noderouting-2 (phase A): after inbounds/accounts/hosts, push the
    # policy plane — the rules and outbound profiles THIS node should
    # enforce (default = every rule; node-scoped rules only when the scope
    # lists this node). Old agents (no policy_routing feature) are skipped
    # with a note, never an error: the master stays direct for them.
    try:
        result.policy = await _push_policy(runtime, client, row, result,
                                           features=features)
    except Exception as exc:  # noqa: BLE001 — routing must not break account sync
        result.policy = {"pushed": False, "reason": str(exc)[:200]}

    if _pending_digests:
        _store_accounts_digests(runtime, node_id, _pending_digests)
    if _pending_listener_states:
        _store_node_listener_state(runtime, node_id,
                                   _pending_listener_states)

    def mutate(session):
        from app.persistence.models import NodeModel

        current = session.get(NodeModel, node_id)
        if current is not None:
            settings = dict(current.settings_json or {})
            settings["last_sync"] = _now().isoformat()
            current.settings_json = settings
            session.commit()
    await asyncio.to_thread(_persist(runtime, mutate))
    return result


async def _add_node_hosts(runtime, row, core_ids: list[str]) -> list[str]:
    """Register the node's address as a Host on every inbound it will serve.

    Placement-aware: an inbound not targeted at this node gets no Host
    here — a subscription must never point at a listener the node does
    not run."""
    from app.platform import inbound_targets

    placement = inbound_targets.load_mapping(runtime.session_factory)

    def _serves(core_id: str, tag: str) -> bool:
        targets = placement.get(f"{core_id}:{tag}")
        return targets is None or str(row.id) in targets

    added: list[str] = []
    remark = f"{row.name} ({{USERNAME}}) [{{PROTOCOL}} - {{TRANSPORT}}]"

    if "xray" in core_ids:
        # xray keeps its hosts in the legacy table consumed by delivery.
        from app import xray as _xray
        from app.db import GetDB, crud
        from app.models.proxy import ProxyHost

        with GetDB() as db:
            for tag in _xray.config.inbounds_by_tag:
                if not _serves("xray", tag):
                    continue
                existing = crud.get_hosts(db, tag)
                if any(host.address == row.address for host in existing):
                    continue
                crud.add_host(db, tag, ProxyHost(remark=remark, address=row.address))
                added.append(f"xray:{tag}")
        try:
            _xray.hosts.update()
        except Exception:  # noqa: BLE001 — rows are persisted; cache refreshes later
            pass

    for core_id in core_ids:
        if core_id == "xray":
            continue
        try:
            document = (await _master_document(runtime, core_id)) or {}
        except Exception:  # noqa: BLE001
            continue
        tags = [inbound.get("tag") for inbound in (document.get("inbounds") or [])
                if inbound.get("tag") and _serves(core_id, inbound["tag"])]
        if not tags:
            continue
        from app.portal.hostengine import HostEntry

        grouped = await runtime.core_hosts.list_grouped(core_id)
        touched: dict[str, list] = {}
        for tag in tags:
            entries = list(grouped.get(tag) or [])
            if any(entry.address == row.address for entry in entries):
                continue
            entries.append(HostEntry(remark=f"{row.name}", address=row.address))
            touched[tag] = entries
            added.append(f"{core_id}:{tag}")
        if touched:
            await runtime.core_hosts.replace_tags(core_id, touched)
    return added


# --------------------------------------------------------------------------- #
# modify / delete
# --------------------------------------------------------------------------- #
async def update_node(runtime, node_id: int, body: NodeUpdate) -> NodeView:
    from app.persistence.models import NodeModel

    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is None:
            raise KeyError(node_id)
        for field in ("name", "address", "port", "api_port",
                      "usage_coefficient", "add_as_new_host"):
            value = getattr(body, field, None)
            if value is not None:
                setattr(current, field, value)
        # Changing how we reach the node invalidates the pinned certificate
        # and the sealed key: the node must be paired again.
        if body.address is not None and body.address != row.address:
            current.status = "pending"
            current.agent_identity = None
            current.agent_credentials_enc = None
            current.certificate_fingerprint = None
        session.commit()
        session.refresh(current)
        session.expunge(current)
        return current

    row = await asyncio.to_thread(_persist(runtime, mutate))
    return _view(row)


async def delete_node(runtime, node_id: int, *, force: bool = False) -> dict:
    """Revoke the panel's authority on the node, then forget it."""
    from app.persistence.models import NodeModel

    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)

    revoked = False
    if row.agent_identity and row.agent_credentials_enc:
        try:
            await asyncio.to_thread(_client(runtime, row).revoke)
            revoked = True
        except NodeClientError as exc:
            if not force:
                raise PermissionError(
                    f"revoking the node's key failed ({exc}); pass force=true only "
                    "after isolating the node") from exc

    def mutate(session):
        current = session.get(NodeModel, node_id)
        if current is not None:
            session.delete(current)
            session.commit()
    await asyncio.to_thread(_persist(runtime, mutate))
    return {"deleted": node_id, "remote_revoked": revoked}


# --------------------------------------------------------------------------- #
# bandwidth limits — push enforcement to the host that carries the traffic
# --------------------------------------------------------------------------- #
# Shaping is host-local: tc filters and nft marks only change what happens on
# the machine forwarding the packets. The panel therefore cannot enforce a
# limit for a user connected through a node; it hands the node the same
# decision its own limiter would have made.

def bandwidth_limits_payload(runtime) -> dict[str, dict]:
    """{user_id: {username, upload_mbps, download_mbps, accounts}}.

    Mirrors what :meth:`BandwidthLimiter._desired` builds locally, minus the
    per-core identities — those are host-specific (a node's ssh uid or dhcp
    lease differs from the master's), so each node resolves its own.
    """
    from sqlalchemy import select

    from app.persistence.models import UserModel

    def read(session):
        rows = session.execute(select(UserModel)).scalars().all()
        owners = all_account_owners(runtime)
        by_user: dict[int, dict[str, list[str]]] = {}
        for (core_id, account_id), user_id in owners.items():
            by_user.setdefault(int(user_id), {}).setdefault(
                str(core_id), []).append(str(account_id))
        payload: dict[str, dict] = {}
        for row in rows:
            user_id = int(row.id)
            payload[str(user_id)] = {
                "username": str(row.username),
                "upload_mbps": max(0, int(row.upload_limit_mbps or 0)),
                "download_mbps": max(0, int(row.download_limit_mbps or 0)),
                "accounts": by_user.get(user_id, {}),
            }
        return payload

    try:
        return _persist(runtime, read)()
    except Exception as exc:  # noqa: BLE001 — shaping push is best-effort
        logger.warning("bandwidth limits could not be read for nodes: %s", exc)
        return {}


async def push_bandwidth_limits(runtime) -> dict[str, Any]:
    """Send the current limits to every paired node. Returns a per-node report."""
    payload = await asyncio.to_thread(bandwidth_limits_payload, runtime)
    if not payload:
        return {"pushed": [], "errors": []}
    loop = asyncio.get_running_loop()
    pushed: list[dict[str, Any]] = []
    errors: list[str] = []

    def _one(row):
        return _client(runtime, row).push_bandwidth_limits(payload)

    for row in paired_nodes(runtime):
        try:
            result = await loop.run_in_executor(None, _one, row)
        except Exception as exc:  # noqa: BLE001 — one node never blocks others
            errors.append(f"node {row.id}: {exc}")
            continue
        pushed.append({"node_id": int(row.id),
                       "limited_users": (result or {}).get("limited_users"),
                       "ok": bool((result or {}).get("ok", True))})
    return {"pushed": pushed, "errors": errors}


# --------------------------------------------------------------------------- #
# telemetry fan-out — what a node knows and the panel cannot see locally
# --------------------------------------------------------------------------- #
# Quota, presence and shaping are all computed from the panel's OWN cores, so
# a user connected through a node looked offline, consumed nothing and was
# never limited. These helpers ask every paired node for the same readings its
# local drivers give it, and never let one unreachable node distort the rest.

def paired_nodes(runtime) -> list[Any]:
    """Rows of every node that finished pairing (cheap, no I/O)."""
    from app.persistence.models import NodeModel

    def read(session):
        return (session.query(NodeModel)
                .filter(NodeModel.agent_type == "zagros_native",
                        NodeModel.agent_credentials_enc.isnot(None))
                .all())

    try:
        rows = _persist(runtime, read)()
    except Exception:  # noqa: BLE001 — telemetry must never break accounting
        logger.debug("node telemetry: cannot enumerate nodes")
        return []
    return list(rows or [])


async def apply_connection_lease(runtime, node_id: int, *, core_id: str,
                                 lease_id: str, connection_id: str, account,
                                 not_after) -> dict[str, Any]:
    """Apply/renew one lease over the existing pinned, signed node channel."""
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    payload = {
        "connection_id": connection_id,
        "not_after": not_after.isoformat(),
        "account": account.model_dump(mode="json"),
    }
    return await asyncio.to_thread(
        _client(runtime, row).apply_connection_lease,
        core_id, lease_id, payload)


async def revoke_connection_lease(runtime, node_id: int, *, core_id: str,
                                  lease_id: str) -> dict[str, Any]:
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    return await asyncio.to_thread(
        _client(runtime, row).revoke_connection_lease, core_id, lease_id)


async def connection_lease_status(runtime, node_id: int, *, core_id: str,
                                  lease_id: str) -> dict[str, Any]:
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    return await asyncio.to_thread(
        _client(runtime, row).connection_lease_status, core_id, lease_id)


async def collect_node_devices(runtime) -> tuple[list[dict], list[str]]:
    """(sessions, failed_node_names) from every paired node."""
    loop = asyncio.get_running_loop()
    sessions: list[dict] = []
    failed: list[str] = []

    def _one(row):
        client = _client(runtime, row)
        response = client.runtime_devices()
        rows = list(response.get("devices") or [])
        for item in rows:
            if isinstance(item, dict):
                item["node_id"] = int(row.id)
        return rows

    for row in paired_nodes(runtime):
        try:
            found = await loop.run_in_executor(None, _one, row)
        except Exception as exc:  # noqa: BLE001 — one node never blocks others
            logger.debug("node %s device collect failed: %s", row.id, exc)
            failed.append(getattr(row, "name", str(row.id)))
            continue
        sessions.extend(found)
    return sessions, failed


async def collect_node_usage(runtime) -> list[Any]:
    """UsageRecord-shaped deltas from every paired node."""
    from app.cores.types import UsageRecord

    loop = asyncio.get_running_loop()
    records: list[Any] = []

    def _one(row):
        client = _client(runtime, row)
        return list(client.runtime_usage().get("usage") or [])

    for row in paired_nodes(runtime):
        try:
            raw = await loop.run_in_executor(None, _one, row)
        except Exception as exc:  # noqa: BLE001 — one node never blocks others
            logger.debug("node %s usage collect failed: %s", row.id, exc)
            continue
        node_id = int(row.id)
        coefficient = float(getattr(row, "usage_coefficient", 1.0) or 1.0)
        for item in raw:
            if not isinstance(item, dict):
                continue
            try:
                up = int(item.get("uplink_bytes") or 0)
                down = int(item.get("downlink_bytes") or 0)
            except (TypeError, ValueError):
                continue
            if not (up or down):
                continue
            if coefficient != 1.0:
                up = int(up * coefficient)
                down = int(down * coefficient)
            records.append(UsageRecord(
                core_id=str(item.get("core_id") or ""),
                account_id=str(item.get("account_id") or ""),
                node_id=node_id,
                uplink_bytes=up,
                downlink_bytes=down,
            ))
    return records


async def sync_bandwidth_limits(runtime) -> dict[str, Any]:
    """Push limits to nodes, recording failures on the node row."""
    try:
        result = await push_bandwidth_limits(runtime)
    except Exception as exc:  # noqa: BLE001 — never break the caller
        return {"pushed": [], "errors": [str(exc)]}
    for message in result.get("errors") or []:
        logger.warning("node bandwidth push: %s", message)
    return result


# --------------------------------------------------------------------------- #
# convergence — a node must end up configured AND running, not merely paired   #
# --------------------------------------------------------------------------- #
# Pairing only proves identity. A freshly installed core still has no listeners
# and no accounts, and it refuses to start until it does — which used to mean
# an operator had to find the "sync config" button before the node served
# anything. These helpers make the panel finish the job it started.

_RUNNING_STATES = frozenset({"running", "starting"})


def native_nodes(runtime) -> list[Any]:
    """Every Zagros-native node row, paired or not."""
    from app.persistence.models import NodeModel

    def read(session):
        return (session.query(NodeModel)
                .filter(NodeModel.agent_type == "zagros_native")
                .all())

    try:
        rows = _persist(runtime, read)()
    except Exception:  # noqa: BLE001 — never break a boot over bookkeeping
        logger.debug("node convergence: cannot enumerate nodes")
        return []
    return list(rows or [])


async def start_node_cores(runtime, node_id: int, *,
                           core_ids: list[str] | None = None) -> dict[str, Any]:
    """Start every installed core that should be serving traffic.

    A core the master does not run is left alone: the node is an extension of
    this panel, not an independent server with its own opinion.
    """
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)
    client = _client(runtime, row)
    inventory = await asyncio.to_thread(client.cores)
    installed = dict(inventory.get("installed") or {})
    master = set(runtime.core_manager.list_cores())

    started: list[str] = []
    errors: list[str] = []
    skipped: list[str] = []
    for core_id in sorted(installed):
        if core_ids is not None and core_id not in set(core_ids):
            continue
        if core_id not in master:
            skipped.append(f"{core_id}: not installed on the master")
            continue
        state = str((installed.get(core_id) or {}).get("state") or "").lower()
        if state in _RUNNING_STATES:
            continue
        try:
            await asyncio.to_thread(client.lifecycle, core_id, "start")
        except Exception as exc:  # noqa: BLE001 — one core never blocks the rest
            errors.append(f"{core_id}: {exc}")
            continue
        started.append(core_id)

    report = {"started": started, "errors": errors, "skipped": skipped}
    try:
        await heartbeat(runtime, node_id)
    except Exception:  # noqa: BLE001 — the state was changed either way
        pass
    return report


async def converge_node(runtime, node_id: int, *,
                        core_ids: list[str] | None = None) -> dict[str, Any]:
    """Push the configuration, then start what the node has to serve.

    Order matters: a node core refuses to start before it owns its listeners
    (identity, inbounds, accounts), so the sync always runs first.
    """
    report: dict[str, Any] = {"synced": None, "started": [], "errors": []}
    try:
        sync = await sync_node(runtime, node_id, core_ids=core_ids)
    except Exception as exc:  # noqa: BLE001 — report, never raise into pairing
        report["errors"].append(f"sync: {exc}")
        return report
    report["synced"] = sync.model_dump(mode="json")
    report["errors"].extend(str(e) for e in (sync.errors or []))
    if core_ids is None or any(
            item.get("core_id") in set(core_ids)
            for item in (sync.pushed or []) if isinstance(item, dict)):
        try:
            started = await start_node_cores(runtime, node_id, core_ids=core_ids)
        except Exception as exc:  # noqa: BLE001
            report["errors"].append(f"start: {exc}")
        else:
            report["started"] = started.get("started") or []
            report["errors"].extend(started.get("errors") or [])
            report.setdefault("skipped", started.get("skipped") or [])
    return report


async def reconnect(runtime, node_id: int) -> NodeView:
    """Bring one node back online — pairing it first when that is what is missing.

    Adding a node only records intent: the agent is installed afterwards, by
    hand, on a machine this panel cannot see. Nothing then moved the row out of
    ``pending``. This is the single entry point that closes that gap, for the
    button, the scheduler and the boot sequence alike:

    1. a paired node only needs a heartbeat (cheapest proof of life);
    2. an unpaired one is discovered on its info port and paired with the
       one-time token the installer carried — against the operator-
       confirmed pin stored on the row when one exists (bug hunt §1 H2),
       or, for a node whose panel-minted token is still inside its short
       lifetime, authorised by that token itself (the Nova-style first
       pairing; the served certificate becomes the stored pin). With
       neither a matching pin nor a live token, automatic pairing
       refuses — loudly — until a human pairs the node manually;
    3. anything that just came up is converged (configuration + start).
    """
    row = await asyncio.to_thread(_get_row, runtime, node_id)
    if row is None:
        raise KeyError(node_id)

    paired = bool(row.agent_identity and row.agent_credentials_enc)
    heartbeat_error = ""
    if paired:
        try:
            return await heartbeat(runtime, node_id)
        except Exception as exc:  # noqa: BLE001 — fall through to re-pairing
            heartbeat_error = str(exc)
            logger.info("node %s heartbeat failed (%s); checking whether it can "
                        "be paired again", node_id, exc)

    # A node that is not reachable keeps its credentials: a container restart
    # is not a reason to throw a working pairing away and demand the installer
    # be run again.
    info = await discover(runtime, node_id)
    if not info.reachable:
        message = info.error or "node is not reachable"
        await _mark_error(runtime, node_id, message)
        raise NodeClientError(message)
    if not info.pending_token:
        if paired:
            # The agent answers, but with no token to offer and no memory of
            # us — the usual cause is a reinstall. Say so, because "re-run the
            # installer" is only half the story: the token has to be rotated
            # first, the old one is spent.
            message = ("this node no longer recognises the stored pairing \u2014 the "
                       "agent looks freshly installed; rotate the installer token "
                       "and run the new command on the node")
        else:
            message = ("the node is not waiting for a registration token \u2014 "
                       "run the installer command on the node")
        await _mark_error(runtime, node_id, message)
        raise NodeClientError(message)
    if not info.certificate_sha256:
        await _mark_error(runtime, node_id, "the node published no certificate")
        raise NodeClientError("the node published no certificate")

    # §1 H2: automatic registration is allowed only against the pin an
    # operator confirmed through the manual pair flow. The fingerprint
    # above came from the node's own unauthenticated info port — sending
    # the one-time token to whoever asserts it would pair a rogue/MITM
    # endpoint and hand it every user credential.
    expected = _normalize_fingerprint(
        str(getattr(row, "expected_certificate_fingerprint", None) or ""))
    served = info.certificate_sha256
    if expected and served == expected:
        view = await pair(runtime, node_id,
                          certificate_fingerprint=expected,
                          node_id_hint=info.node_id)
    elif _auto_pair_state(row) == "eligible":
        # Nova-style first pairing: the panel minted this node's token
        # (a sudo act) and it is still inside its short lifetime — the
        # token, not the self-asserted fingerprint, is the authorisation.
        # pair() re-verifies the token panel-side, pins the certificate
        # the node actually serves, and stores it as the expectation, so
        # this exception can never repeat for this node (§1 H2 applies
        # from the first successful pairing on).
        view = await pair(runtime, node_id,
                          certificate_fingerprint=served,
                          node_id_hint=info.node_id,
                          token_authorized=True)
        await asyncio.to_thread(_audit_auto_pair, runtime, row)
    elif _auto_pair_state(row) == "expired":
        message = ("the installer token has expired — regenerate the "
                   "installer command and run the new one on the node")
        await _mark_error(runtime, node_id, message)
        raise NodeClientError(message)
    elif expected:
        message = ("the node is serving a different certificate than the one "
                   "an operator confirmed — if the agent was reinstalled, "
                   "confirm the new fingerprint and pair it manually")
        await _mark_error(runtime, node_id, message)
        raise NodeClientError(message)
    else:
        message = ("the node's certificate fingerprint has not been confirmed "
                   "by an operator — compare the fingerprint the installer "
                   "printed on the node with discovery and pair it manually "
                   "once; automatic pairing never trusts a fingerprint the "
                   "node asserts about itself")
        await _mark_error(runtime, node_id, message)
        raise NodeClientError(message)
    try:
        await converge_node(runtime, node_id)
    except Exception as exc:  # noqa: BLE001 — pairing already succeeded
        logger.warning("node %s paired but could not be converged: %s",
                       node_id, exc)
    return view


async def reconnect_all(runtime) -> dict[str, Any]:
    """Reconnect every native node. Used at boot and by the scheduler."""
    report: dict[str, Any] = {"checked": 0, "connected": [], "paired": [],
                              "failed": {}}
    for row in native_nodes(runtime):
        report["checked"] += 1
        was_connected = row.status == "connected"
        try:
            view = await reconnect(runtime, int(row.id))
        except Exception as exc:  # noqa: BLE001 — one node never blocks the rest
            report["failed"][str(row.name)] = str(exc)[:300]
            continue
        bucket = "connected" if was_connected else "paired"
        report[bucket].append({"node_id": int(row.id), "name": view.name,
                               "status": view.status})
    return report
