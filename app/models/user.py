import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union, TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator, model_validator

from app import xray
if TYPE_CHECKING:
    from app.models.admin import Admin
from app.models.proxy import ProxySettings, ProxyTypes
from app.subscription.share import generate_v2ray_links, service_tag_order
from app.utils.jwt import create_subscription_token

USERNAME_REGEXP = re.compile(r"^(?=\w{3,32}\b)[a-zA-Z0-9-_@.]+(?:_[a-zA-Z0-9-_@.]+)*$")


class ReminderType(str, Enum):
    expiration_date = "expiration_date"
    data_usage = "data_usage"


class UserStatus(str, Enum):
    active = "active"
    disabled = "disabled"
    limited = "limited"
    expired = "expired"
    on_hold = "on_hold"
    # Seam map §2.4: soft-delete state (row stays; set only through the
    # delete funnel — Block B B-2; Block A's service-delete path already
    # lands here per Services spec endpoint #5).
    deleted = "deleted"


class UserStatusModify(str, Enum):
    # 'limited'/'expired' are accepted as read-back values: dashboards and
    # Marzban-style bots echo the user's CURRENT status on modify. Sending
    # back what the panel itself reports must never be a 422 — the expire/
    # data-limit re-evaluation in crud.update_user decides the effective
    # state (e.g. expired + future expire => active again).
    active = "active"
    disabled = "disabled"
    on_hold = "on_hold"
    limited = "limited"
    expired = "expired"


class UserStatusCreate(str, Enum):
    active = "active"
    on_hold = "on_hold"


class UserDataLimitResetStrategy(str, Enum):
    no_reset = "no_reset"
    day = "day"
    week = "week"
    month = "month"
    year = "year"


class NextPlanModel(BaseModel):
    # Rebecca Clients §2.3 shape: a stored row adds id/user_id; the queue
    # fields (position, trigger_on, start_on_first_connect,
    # increase_data_limit) complete Zagros' original four (C-1).
    id: Optional[int] = None
    data_limit: Optional[int] = None
    expire: Optional[int] = None
    add_remaining_traffic: bool = False
    fire_on_either: bool = True
    increase_data_limit: bool = False
    start_on_first_connect: bool = False
    trigger_on: str = "either"
    position: int = 0
    model_config = ConfigDict(from_attributes=True)

    @field_validator("trigger_on", mode="before")
    @classmethod
    def validate_trigger_on(cls, v):
        if v is None or v == "":
            return "either"
        if v not in ("either", "data", "expire", "both"):
            raise ValueError("trigger_on must be one of: either, data, expire, both")
        return v

    @model_validator(mode="before")
    @classmethod
    def fill_unflushed_defaults(cls, data):
        # SQLAlchemy column defaults land at INSERT; a not-yet-flushed
        # ORM row reads None for them. Coerce to the field defaults so
        # validating a fresh row never fails on storage timing.
        if not isinstance(data, dict):
            data = {f: getattr(data, f, None) for f in (
                "id", "data_limit", "expire", "add_remaining_traffic",
                "fire_on_either", "increase_data_limit",
                "start_on_first_connect", "trigger_on", "position")}
        out = dict(data)
        for name, default in (("add_remaining_traffic", False),
                              ("fire_on_either", True),
                              ("increase_data_limit", False),
                              ("start_on_first_connect", False),
                              ("trigger_on", "either"), ("position", 0)):
            if out.get(name) is None:
                out[name] = default
        return out


# Rebecca's username rule for the NEW dashboard endpoints (seam map §2.1,
# C-12). The engine validator USERNAME_REGEXP above keeps Zagros' stricter
# rule for every legacy surface (dashboard legacy API + both bot copies).
REBECCA_USERNAME_REGEXP = re.compile(r"^[A-Za-z0-9._@-]{3,32}$")
TELEGRAM_ID_REGEXP = re.compile(r"^[\w.@+\- ]+$")
CONTACT_NUMBER_REGEXP = re.compile(r"^[0-9+\-() ]+$")
CREDENTIAL_KEY_REGEXP = re.compile(
    r"^([0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")
ALLOWED_FLOWS = ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")


def effective_status(user) -> str:
    """The ONLY place status + markers are interpreted for DISPLAY
    (seam map §2.4). Returns one of Rebecca's six statuses as a string.

    The stored status wins as-is — the two disable markers never rename
    a status (enablement is ``provisioning.account_enabled``'s job, and
    it never feeds back into display). Kept total over legacy rows whose
    status may arrive as a plain string."""
    status = getattr(user, "status", None)
    value = getattr(status, "value", status)
    return str(value or UserStatus.active.value)


class User(BaseModel):
    proxies: Dict[ProxyTypes, ProxySettings] = {}
    expire: Optional[int] = Field(None, nullable=True)
    data_limit: Optional[int] = Field(
        ge=0, default=None, description="data_limit can be 0 or greater"
    )
    data_limit_reset_strategy: UserDataLimitResetStrategy = (
        UserDataLimitResetStrategy.no_reset
    )
    # Two independent limits. IP overflow never changes account status: only
    # the newest source IP is temporarily blocked on managed VPN inbounds.
    ip_limit: Optional[int] = Field(
        None, ge=0,
        description="max simultaneous source IPs across every core; 0/None = unlimited")
    # Stable subscription enrollment only. When positive, X-Device-ID or
    # X-HWID is mandatory; IP/User-Agent are never treated as device IDs.
    device_limit: Optional[int] = Field(
        None, ge=0,
        description="max enrolled subscription HWIDs; 0/None = unlimited")
    # Aggregate across every core/connection for this user. Strict integers
    # reject NaN, booleans, strings and fractional values at the API boundary.
    download_limit_mbps: int = Field(
        0, strict=True, ge=0, le=100_000,
        description="aggregate download ceiling in Mbps; 0 = unlimited")
    upload_limit_mbps: int = Field(
        0, strict=True, ge=0, le=100_000,
        description="aggregate upload ceiling in Mbps; 0 = unlimited")
    inbounds: Dict[ProxyTypes, List[str]] = {}
    note: Optional[str] = Field(None, nullable=True)
    sub_updated_at: Optional[datetime] = Field(None, nullable=True)
    sub_last_user_agent: Optional[str] = Field(None, nullable=True)
    online_at: Optional[datetime] = Field(None, nullable=True)

    @field_serializer("online_at", mode="plain", check_fields=False)
    def serialize_online_at(self, dt: datetime | None) -> str | None:
        if dt is None:
            return None
        if isinstance(dt, datetime):
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        return str(dt)
    on_hold_expire_duration: Optional[int] = Field(None, nullable=True)
    on_hold_timeout: Optional[Union[datetime, None]] = Field(None, nullable=True)

    auto_delete_in_days: Optional[int] = Field(None, nullable=True)

    next_plan: Optional[NextPlanModel] = Field(None, nullable=True)
    # Rebecca Clients (C-1): the ordered auto-renew rule list. When a
    # payload carries it (not None), it REPLACES the stored list whole;
    # the singular field above remains for legacy (bot) callers and maps
    # onto the head rule only.
    next_plans: Optional[List[NextPlanModel]] = Field(None, nullable=True)

    # Rebecca Clients (C-3): the single credential key (Xray-family
    # derivation source). Manual entry must be a 32-char hex string or a
    # UUID; absent on create = generated server-side by the new API.
    credential_key: Optional[str] = Field(None, nullable=True)
    # Rebecca Clients (C-7): contact fields (validated below).
    telegram_id: Optional[str] = Field(None, nullable=True)
    contact_number: Optional[str] = Field(None, nullable=True)
    # Rebecca Clients (C-4): top-level flow — projected to/from the VLESS
    # proxy settings by crud (no second storage).
    flow: Optional[str] = Field(None, nullable=True)
    # Rebecca Clients (C-2): single aggregate speed in kbps — a PROJECTION
    # of the Zagros Mbps pair (the pair stays the store of truth). A write
    # collapses the pair symmetrically; reads never mutate it.
    speed_limit_kbps: Optional[int] = Field(
        None, ge=0, le=1_000_000_000, nullable=True)
    # Rebecca Clients (C-6): label assignment inputs (group by id, tags by
    # name). None = no change on modify; create defaults to none.
    group_id: Optional[int] = Field(None, nullable=True)
    tags: Optional[List[str]] = Field(None, nullable=True)

    # Multi-core access grants (Zagros): core_id → selected inbound tags.
    # One dashboard user may hold protocols from MANY cores (vless on xray,
    # hysteria2 on sing-box, wireguard, openvpn, ...). Absent (None) keeps the
    # current grants; an explicit mapping applies a diff per listed core.
    core_access: Optional[Dict[str, List[str]]] = Field(
        None, description="per-core inbound grants: {core_id: [tag, ...]}")
    # Service-only provisioning (operator decision, 2026-12-10): the service whose
    # hosts define this client's inbound access. Required on API
    # creation; direct core_access/proxies/inbounds grants are refused
    # by the API gate (app/platform/service_gate.py).
    service_id: Optional[int] = Field(None, nullable=True)

    @field_validator("core_access", mode="before")
    def validate_core_access(cls, v):
        if v is None:
            return v
        if not isinstance(v, dict):
            raise ValueError("core_access must be an object {core_id: [tags]}")
        out: dict[str, list[str]] = {}
        for core_id, tags in v.items():
            if not isinstance(core_id, str) or not core_id:
                raise ValueError("core_access keys must be core ids")
            if not isinstance(tags, (list, tuple)):
                raise ValueError(f"core_access['{core_id}'] must be a list of inbound tags")
            out[core_id] = [str(t) for t in tags]
        return out

    @field_validator('data_limit', mode='before')
    def cast_to_int(cls, v):
        if v is None:  # Allow None values
            return v
        if isinstance(v, float):  # Allow float to int conversion
            return int(v)
        if isinstance(v, int):  # Allow integers directly
            return v
        raise ValueError("data_limit must be an integer or a float, not a string")  # Reject strings

    @field_validator("proxies", mode="before")
    def validate_proxies(cls, v, values, **kwargs):
        """Normalize legacy Xray proxies without deciding user validity.

        A Zagros user may be intentionally non-Xray (WireGuard/OpenVPN/SSH/
        SoftEther/sing-box only). Creation validity therefore belongs to
        ``UserCreate`` where both proxies and ``core_access`` are visible;
        enforcing non-empty proxies here made template-only users fail 422
        before the API could provision their real core grants.
        """
        v = v or {}
        return {
            proxy_type: ProxySettings.from_dict(
                proxy_type, v.get(proxy_type, {}))
            for proxy_type in v
        }

    @field_validator("username", check_fields=False)
    @classmethod
    def validate_username(cls, v):
        if not USERNAME_REGEXP.match(v):
            raise ValueError(
                "Username only can be 3 to 32 characters and contain a-z, 0-9, and underscores in between."
            )
        return v

    @field_validator("note", check_fields=False)
    @classmethod
    def validate_note(cls, v):
        if v and len(v) > 500:
            raise ValueError("User's note can be a maximum of 500 character")
        return v

    @field_validator("telegram_id", check_fields=False)
    @classmethod
    def validate_telegram_id(cls, v):
        if v and not TELEGRAM_ID_REGEXP.match(v):
            raise ValueError("Telegram ID can only contain letters, digits, underscores, dots, @, +, - and spaces")
        return v

    @field_validator("contact_number", check_fields=False)
    @classmethod
    def validate_contact_number(cls, v):
        if v and not CONTACT_NUMBER_REGEXP.match(v):
            raise ValueError("Contact number can only contain digits, +, -, parentheses and spaces")
        return v

    @field_validator("credential_key", check_fields=False)
    @classmethod
    def validate_credential_key(cls, v):
        if v and not CREDENTIAL_KEY_REGEXP.match(v):
            raise ValueError("Credential key must be a 32-char hex string or a UUID")
        return v

    @field_validator("flow", check_fields=False)
    @classmethod
    def validate_flow(cls, v):
        if v is not None and v not in ALLOWED_FLOWS:
            raise ValueError("Unsupported flow")
        return v

    @field_validator("on_hold_expire_duration", "on_hold_timeout", mode="before")
    def validate_timeout(cls, v, values):
        # Check if expire is 0 or None and timeout is not 0 or None
        if (v in (0, None)):
            return None
        return v


class UserCreate(User):
    username: str
    status: UserStatusCreate = None
    # f-panel-4: optional delivery mode at creation
    # ('default' | 'subscription' | 'application'); 'default'/None leaves
    # both per-user columns NULL so the user follows the panel-wide
    # Subscriptions setting.
    access_mode: str | None = None
    # f-reseller-policy-1: the template a user is created from. Optional for
    # API compatibility — REQUIRED server-side when the creating admin has
    # enforced templates (allowed_template_ids), where the template's quota,
    # expiry and access are re-applied here regardless of the sent values.
    template_id: int | None = None
    # Marzban parity fix (pydantic-v2 migration regression): in v1 the
    # inbounds validator ran with ``always=True``, so an omitted ``inbounds``
    # meant "include every inbound of the selected protocols". In v2
    # validators never run for defaulted (missing) fields — without
    # validate_default=True a fresh API-created user silently ended up with
    # EVERY inbound excluded (empty subscription!). UserModify is left
    # untouched on purpose: there the omission must mean "no change".
    inbounds: Dict[ProxyTypes, List[str]] = Field(default={}, validate_default=True)

    @model_validator(mode="after")
    def validate_has_real_access(self):
        """A new user needs Xray proxies OR at least one real core grant.

        ``UserModify`` must stay partial, so this creation-only invariant
        cannot live on the shared base model.
        """
        has_core_access = any(bool(tags) for tags in (self.core_access or {}).values())
        if not self.proxies and not has_core_access \
                and self.service_id is None:
            raise ValueError(
                "Each user needs a service_id (clients are created via "
                "Services only)"
            )
        return self

    model_config = ConfigDict(json_schema_extra={
        "example": {
            "username": "user1234",
            "proxies": {
                "vmess": {"id": "35e4e39c-7d5c-4f4b-8b71-558e4f37ff53"},
                "vless": {},
            },
            "inbounds": {
                "vmess": ["VMess TCP", "VMess Websocket"],
                "vless": ["VLESS TCP REALITY", "VLESS GRPC REALITY"],
            },
            "next_plan": {
                "data_limit": 0,
                "expire": 0,
                "add_remaining_traffic": False,
                "fire_on_either": True
            },
            "expire": 0,
            "data_limit": 0,
            "data_limit_reset_strategy": "no_reset",
            "status": "active",
            "note": "",
            "on_hold_timeout": "2023-11-03T20:30:00",
            "on_hold_expire_duration": 0,
        }
    })

    @property
    def excluded_inbounds(self):
        excluded = {}
        for proxy_type in self.proxies:
            excluded[proxy_type] = []
            for inbound in xray.config.inbounds_by_protocol.get(proxy_type, []):
                if not inbound["tag"] in self.inbounds.get(proxy_type, []):
                    excluded[proxy_type].append(inbound["tag"])

        return excluded

    @field_validator("inbounds", mode="before")
    def validate_inbounds(cls, inbounds, values, **kwargs):
        proxies = values.data.get("proxies", [])

        # delete inbounds that are for protocols not activated
        for proxy_type in inbounds.copy():
            if proxy_type not in proxies:
                del inbounds[proxy_type]

        # check by proxies to ensure that every protocol has inbounds set
        for proxy_type in proxies:
            tags = inbounds.get(proxy_type)

            if tags:
                for tag in tags:
                    if tag not in xray.config.inbounds_by_tag:
                        raise ValueError(f"Inbound {tag} doesn't exist")

            # elif isinstance(tags, list) and not tags:
            #     raise ValueError(f"{proxy_type} inbounds cannot be empty")

            else:
                inbounds[proxy_type] = [
                    i["tag"]
                    for i in xray.config.inbounds_by_protocol.get(proxy_type, [])
                ]

        return inbounds

    @field_validator("status", mode="before")
    def validate_status(cls, status, values):
        on_hold_expire = values.data.get("on_hold_expire_duration")
        expire = values.data.get("expire")
        if status == UserStatusCreate.on_hold:
            if (on_hold_expire == 0 or on_hold_expire is None):
                raise ValueError("User cannot be on hold without a valid on_hold_expire_duration.")
            if expire:
                raise ValueError("User cannot be on hold with specified expire.")
        return status


class UserModify(User):
    status: UserStatusModify = None
    data_limit_reset_strategy: UserDataLimitResetStrategy = None
    # f-xrayclear-1: PATCH semantics for the protocol maps. The parent User
    # defaults both to {} — indistinguishable from an explicit empty mapping,
    # so an admin who removed every Xray protocol in the dashboard was
    # silently ignored ("no change") and the protocols stayed applied.
    # None (field omitted) = no change; {} = remove every protocol/inbound.
    proxies: Optional[Dict[ProxyTypes, ProxySettings]] = None
    inbounds: Optional[Dict[ProxyTypes, List[str]]] = None
    # PATCH semantics: omitted keeps current; explicit 0 removes the limit.
    download_limit_mbps: Optional[int] = Field(
        None, strict=True, ge=0, le=100_000)
    upload_limit_mbps: Optional[int] = Field(
        None, strict=True, ge=0, le=100_000)
    model_config = ConfigDict(json_schema_extra={
        "example": {
            "proxies": {
                "vmess": {"id": "35e4e39c-7d5c-4f4b-8b71-558e4f37ff53"},
                "vless": {},
            },
            "inbounds": {
                "vmess": ["VMess TCP", "VMess Websocket"],
                "vless": ["VLESS TCP REALITY", "VLESS GRPC REALITY"],
            },
            "next_plan": {
                "data_limit": 0,
                "expire": 0,
                "add_remaining_traffic": False,
                "fire_on_either": True
            },
            "expire": 0,
            "data_limit": 0,
            "data_limit_reset_strategy": "no_reset",
            "status": "active",
            "note": "",
            "on_hold_timeout": "2023-11-03T20:30:00",
            "on_hold_expire_duration": 0,
        }
    })

    @property
    def excluded_inbounds(self):
        """Translate the legacy include-list into persisted exclusions.

        Marzban/Zagros uses ``{protocol: []}`` as the canonical spelling for
        "all current inbounds of this protocol" (the create model and the
        dashboard inbound tree already follow that contract).  The modify
        path previously interpreted the same empty list as "exclude every
        inbound". Editing an existing user after adding a VLESS inbound then
        persisted the new tag as excluded, so both VLESS and the user's old
        Shadowsocks section rendered as unavailable in the portal.
        """
        excluded = {}
        for proxy_type, selected in self.inbounds.items():
            excluded[proxy_type] = []
            if not selected:
                continue  # canonical wildcard: every current inbound
            selected_tags = set(selected)
            for inbound in xray.config.inbounds_by_protocol.get(proxy_type, []):
                if inbound["tag"] not in selected_tags:
                    excluded[proxy_type].append(inbound["tag"])

        return excluded

    @field_validator("inbounds", mode="before")
    def validate_inbounds(cls, inbounds, values, **kwargs):
        # check with inbounds, "proxies" is optional on modifying
        # so inbounds particularly can be modified
        if inbounds:
            for proxy_type, tags in inbounds.items():

                # if not tags:
                #     raise ValueError(f"{proxy_type} inbounds cannot be empty")

                for tag in tags:
                    if tag not in xray.config.inbounds_by_tag:
                        raise ValueError(f"Inbound {tag} doesn't exist")

        return inbounds

    @field_validator("proxies", mode="before")
    def validate_proxies(cls, v):
        return {
            proxy_type: ProxySettings.from_dict(
                proxy_type, v.get(proxy_type, {}))
            for proxy_type in v
        }

    @field_validator("status", mode="before")
    def validate_status(cls, status, values):
        on_hold_expire = values.data.get("on_hold_expire_duration")
        expire = values.data.get("expire")
        if status == UserStatusCreate.on_hold:
            if (on_hold_expire == 0 or on_hold_expire is None):
                raise ValueError("User cannot be on hold without a valid on_hold_expire_duration.")
            if expire:
                raise ValueError("User cannot be on hold with specified expire.")
        return status


class UserResponse(User):
    # f-templink-1: creation template link (null = created without one)
    template_id: Optional[int] = None
    username: str
    status: UserStatus
    used_traffic: int
    lifetime_used_traffic: int = 0
    created_at: datetime
    links: List[str] = []
    subscription_url: str = ""
    proxies: dict
    excluded_inbounds: Dict[ProxyTypes, List[str]] = {}
    # Rebecca Clients (C-6): label projections, read from the ORM
    # properties of the same names (app/db/models.py User.group/.tags).
    group: Optional[dict] = None
    # Block C (C-1): the member service id (legacy users.service_id) —
    # feeds the §1.6 render order on the legacy link path; None keeps
    # config order.
    service_id: Optional[int] = None
    # Revocation instant — never serialized (exclude), it only feeds the
    # stable subscription-token issuance below (§1 M1 via seam §2.11).
    sub_revoked_at: Optional[datetime] = Field(None, exclude=True)

    admin: Optional[Any] = None
    model_config = ConfigDict(from_attributes=True)

    @field_serializer("admin", mode="plain", check_fields=False)
    def serialize_admin(self, admin_obj: Any) -> dict | None:
        if admin_obj is None:
            return None
        if hasattr(admin_obj, "username"):
            return {
                "id": getattr(admin_obj, "id", None),
                "username": getattr(admin_obj, "username", None),
                "is_sudo": getattr(admin_obj, "is_sudo", False),
            }
        return admin_obj if isinstance(admin_obj, dict) else None

    @model_validator(mode="after")
    def validate_links(self):
        if not self.links:
            self.links = generate_v2ray_links(
                self.proxies, self.inbounds, extra_data=self.model_dump(),
                reverse=False,
                tag_order=service_tag_order(self.service_id),
            )
        return self

    @model_validator(mode="after")
    def project_flow(self):
        # C-4: flow projects top-level from the VLESS settings (the one
        # storage). Writing the projected value back is idempotent, so
        # internal round-trips (revoke, bot edits) are safe. The C-2
        # speed projection deliberately does NOT live here: a response
        # model that always carries speed_limit_kbps would make every
        # round-trip look like an explicit kbps write and collapse an
        # asymmetric Mbps pair — the projection is computed only by the
        # Rebecca payload builders (app/platform/users_api.py).
        if self.flow is None:
            vless = (self.proxies or {}).get(ProxyTypes.VLESS)
            settings = vless if isinstance(vless, dict) else (
                vless.model_dump() if vless is not None else {})
            flow = (settings or {}).get("flow")
            self.flow = flow or ""
        return self

    @model_validator(mode="after")
    def validate_subscription_url(self):
        if not self.subscription_url:
            # The public link shape comes from the dashboard's Subscription
            # settings (public domain/scheme/port + path) with the environment
            # (SUBSCRIPTION_URL_PREFIX / PANEL_BASE_URL) as the fallback — the
            # same recipe the Users page uses for copy/QR, so a bot reading
            # this field (Mirza, scripts) hands out the same link the panel
            # shows. /zagros/sub/<token> remains a server-side legacy alias
            # only; no newly generated URL carries the old namespace.
            from app.platform.subscription_links import subscription_url

            # §1 M1 (seam §2.11): pin issuance to the STORED instant —
            # the user's creation, or the last revocation when newer — so
            # serializing the same user twice yields the same URL. A
            # revoke still kills previously handed-out links, because
            # validation rejects tokens issued at/before sub_revoked_at.
            issued_ts = self.created_at.timestamp()
            if self.sub_revoked_at and self.sub_revoked_at > self.created_at:
                # +0.5s: the token's second-precision issuance must land
                # strictly AFTER the revocation instant, or the fresh
                # link would be born revoked (validation compares >).
                issued_ts = self.sub_revoked_at.timestamp() + 0.5
            _admin_name = None
            if isinstance(self.admin, dict):
                _admin_name = self.admin.get("username")
            elif self.admin is not None:
                _admin_name = getattr(self.admin, "username", None)
            self.subscription_url = subscription_url(
                create_subscription_token(self.username, issued_at=issued_ts),
                admin_username=_admin_name)
        return self

    @field_validator("proxies", mode="before")
    def validate_proxies(cls, v, values, **kwargs):
        if isinstance(v, list):
            v = {p.type: p.settings for p in v}
        return super().validate_proxies(v, values, **kwargs)

    @field_validator("used_traffic", "lifetime_used_traffic", mode='before')
    def cast_to_int(cls, v):
        if v is None:  # Allow None values
            return v
        if isinstance(v, float):  # Allow float to int conversion
            return int(v)
        if isinstance(v, int):  # Allow integers directly
            return v
        raise ValueError("must be an integer or a float, not a string")  # Reject strings


class SubscriptionUserResponse(UserResponse):
    admin: Any | None = Field(default=None, exclude=True)
    excluded_inbounds: Dict[ProxyTypes, List[str]] | None = Field(None, exclude=True)
    note: str | None = Field(None, exclude=True)
    inbounds: Dict[ProxyTypes, List[str]] | None = Field(None, exclude=True)
    auto_delete_in_days: int | None = Field(None, exclude=True)
    model_config = ConfigDict(from_attributes=True)


class UsersResponse(BaseModel):
    users: List[UserResponse]
    total: int


class UserUsageResponse(BaseModel):
    node_id: Union[int, None] = None
    node_name: str
    used_traffic: int

    @field_validator("used_traffic",  mode='before')
    def cast_to_int(cls, v):
        if v is None:  # Allow None values
            return v
        if isinstance(v, float):  # Allow float to int conversion
            return int(v)
        if isinstance(v, int):  # Allow integers directly
            return v
        raise ValueError("must be an integer or a float, not a string")  # Reject strings


class UserUsagesResponse(BaseModel):
    username: str
    usages: List[UserUsageResponse]


class UsersUsagesResponse(BaseModel):
    usages: List[UserUsageResponse]
