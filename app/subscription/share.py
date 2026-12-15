import base64
import random
import secrets
from collections import defaultdict
from datetime import datetime as dt
from datetime import timedelta
from typing import TYPE_CHECKING, List, Literal, Union

from jdatetime import date as jd

from app import xray
from app.utils.system import get_public_ip, get_public_ipv6, readable_size

from . import *

if TYPE_CHECKING:
    from app.models.user import UserResponse

from config import (
    ACTIVE_STATUS_TEXT,
    DISABLED_STATUS_TEXT,
    EXPIRED_STATUS_TEXT,
    LIMITED_STATUS_TEXT,
    ONHOLD_STATUS_TEXT,
)

SERVER_IP = get_public_ip()
SERVER_IPV6 = get_public_ipv6()

STATUS_EMOJIS = {
    "active": "✅",
    "expired": "⌛️",
    "limited": "🪫",
    "disabled": "❌",
    "on_hold": "🔌",
}

STATUS_TEXTS = {
    "active": ACTIVE_STATUS_TEXT,
    "expired": EXPIRED_STATUS_TEXT,
    "limited": LIMITED_STATUS_TEXT,
    "disabled": DISABLED_STATUS_TEXT,
    "on_hold": ONHOLD_STATUS_TEXT,
}


_TAG_ORDER_CACHE: dict = {}
_TAG_ORDER_TTL = 30.0


def clear_service_tag_order_cache() -> None:
    _TAG_ORDER_CACHE.clear()


def service_tag_order(service_id) -> list | None:
    """Block C (C-1, §1.6) on the legacy render path: the member
    service's effectively-enabled LEGACY (xray) inbound tags in rhost
    sort order. Best-effort by contract — no service, no platform
    runtime, or any failure returns None and the render keeps config
    order, byte-for-byte the pre-C-1 behaviour.

    Cached 30 s per service (speed pass): this runs inside
    UserResponse validation, i.e. once per user on every list page,
    and membership only changes on host edits (which clear the cache
    via clear_service_tag_order_cache)."""
    if not service_id:
        return None
    import time as _time

    cached = _TAG_ORDER_CACHE.get(service_id)
    if cached is not None and _time.monotonic() - cached[0] < _TAG_ORDER_TTL:
        return list(cached[1]) if cached[1] is not None else None
    result = _service_tag_order_uncached(service_id)
    _TAG_ORDER_CACHE[service_id] = (_time.monotonic(), result)
    return list(result) if result is not None else None


def _service_tag_order_uncached(service_id) -> list | None:
    try:
        from app.platform import services as _svc

        runtime = _svc.platform_runtime()
        if runtime is None:
            return None
        sf = runtime.session_factory
        tags: list = []
        for entry in _svc.service_rhosts(sf, service_id):
            rhost = entry["rhost"]
            if rhost["core_id"] != _svc.LEGACY_CORE_ID:
                continue
            if _svc.rhost_effective_disabled(sf, rhost):
                continue
            if rhost["inbound_tag"] not in tags:
                tags.append(rhost["inbound_tag"])
        return tags or None
    except Exception:  # noqa: BLE001 — render fail-safe (see docstring)
        return None


def generate_v2ray_links(proxies: dict, inbounds: dict, extra_data: dict, reverse: bool,
                         tag_order: list | None = None) -> list:
    format_variables = setup_format_variables(extra_data)
    conf = V2rayShareLink()
    return process_inbounds_and_tags(inbounds, proxies, format_variables, conf=conf,
                                     reverse=reverse, tag_order=tag_order)


def generate_clash_subscription(
        proxies: dict, inbounds: dict, extra_data: dict, reverse: bool, is_meta: bool = False,
        tag_order: list | None = None
) -> str:
    if is_meta is True:
        conf = ClashMetaConfiguration()
    else:
        conf = ClashConfiguration()

    format_variables = setup_format_variables(extra_data)
    return process_inbounds_and_tags(
        inbounds, proxies, format_variables, conf=conf, reverse=reverse,
        tag_order=tag_order
    )


def generate_singbox_subscription(
        proxies: dict, inbounds: dict, extra_data: dict, reverse: bool,
        tag_order: list | None = None
) -> str:
    conf = SingBoxConfiguration()

    format_variables = setup_format_variables(extra_data)
    return process_inbounds_and_tags(
        inbounds, proxies, format_variables, conf=conf, reverse=reverse,
        tag_order=tag_order
    )


def generate_outline_subscription(
        proxies: dict, inbounds: dict, extra_data: dict, reverse: bool,
        tag_order: list | None = None,
) -> str:
    conf = OutlineConfiguration()

    format_variables = setup_format_variables(extra_data)
    return process_inbounds_and_tags(
        inbounds, proxies, format_variables, conf=conf, reverse=reverse,
        tag_order=tag_order
    )


def generate_v2ray_json_subscription(
        proxies: dict, inbounds: dict, extra_data: dict, reverse: bool,
        tag_order: list | None = None,
) -> str:
    conf = V2rayJsonConfig()

    format_variables = setup_format_variables(extra_data)
    return process_inbounds_and_tags(
        inbounds, proxies, format_variables, conf=conf, reverse=reverse,
        tag_order=tag_order
    )


def generate_subscription(
        user: "UserResponse",
        config_format: Literal["v2ray", "clash-meta", "clash", "sing-box", "outline", "v2ray-json"],
        as_base64: bool,
        reverse: bool,
) -> str:
    kwargs = {
        "proxies": user.proxies,
        "inbounds": user.inbounds,
        "extra_data": user.__dict__,
        "reverse": reverse,
        "tag_order": service_tag_order(getattr(user, "service_id", None)),
    }

    if config_format == "v2ray":
        config = "\n".join(generate_v2ray_links(**kwargs))
    elif config_format == "clash-meta":
        config = generate_clash_subscription(**kwargs, is_meta=True)
    elif config_format == "clash":
        config = generate_clash_subscription(**kwargs)
    elif config_format == "sing-box":
        config = generate_singbox_subscription(**kwargs)
    elif config_format == "outline":
        config = generate_outline_subscription(**kwargs)
    elif config_format == "v2ray-json":
        config = generate_v2ray_json_subscription(**kwargs)
    else:
        raise ValueError(f'Unsupported format "{config_format}"')

    if as_base64:
        config = base64.b64encode(config.encode()).decode()

    return config


def format_time_left(seconds_left: int) -> str:
    if not seconds_left or seconds_left <= 0:
        return "∞"

    minutes, seconds = divmod(seconds_left, 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    months, days = divmod(days, 30)

    result = []
    if months:
        result.append(f"{months}m")
    if days:
        result.append(f"{days}d")
    if hours and (days < 7):
        result.append(f"{hours}h")
    if minutes and not (months or days):
        result.append(f"{minutes}m")
    if seconds and not (months or days):
        result.append(f"{seconds}s")
    return " ".join(result)


def setup_format_variables(extra_data: dict) -> dict:
    from app.models.user import UserStatus

    user_status = extra_data.get("status")
    expire_timestamp = extra_data.get("expire")
    on_hold_expire_duration = extra_data.get("on_hold_expire_duration")
    now = dt.utcnow()
    now_ts = now.timestamp()

    if user_status != UserStatus.on_hold:
        if expire_timestamp is not None and expire_timestamp >= 0:
            seconds_left = expire_timestamp - int(dt.utcnow().timestamp())
            expire_datetime = dt.fromtimestamp(expire_timestamp)
            expire_date = expire_datetime.date()
            jalali_expire_date = jd.fromgregorian(
                year=expire_date.year, month=expire_date.month, day=expire_date.day
            ).strftime("%Y-%m-%d")
            if now_ts < expire_timestamp:
                days_left = (expire_datetime - dt.utcnow()).days + 1
                time_left = format_time_left(seconds_left)
            else:
                days_left = "0"
                time_left = "0"

        else:
            days_left = "∞"
            time_left = "∞"
            expire_date = "∞"
            jalali_expire_date = "∞"
    else:
        if on_hold_expire_duration is not None and on_hold_expire_duration >= 0:
            days_left = timedelta(seconds=on_hold_expire_duration).days
            time_left = format_time_left(on_hold_expire_duration)
            expire_date = "-"
            jalali_expire_date = "-"
        else:
            days_left = "∞"
            time_left = "∞"
            expire_date = "∞"
            jalali_expire_date = "∞"

    if extra_data.get("data_limit"):
        data_limit = readable_size(extra_data["data_limit"])
        data_left = extra_data["data_limit"] - extra_data["used_traffic"]
        if data_left < 0:
            data_left = 0
        data_left = readable_size(data_left)
    else:
        data_limit = "∞"
        data_left = "∞"

    _status = str(getattr(extra_data.get("status"), "value",
                          extra_data.get("status")) or "")
    status_emoji = STATUS_EMOJIS.get(_status) or ""
    status_text = STATUS_TEXTS.get(_status) or ""

    format_variables = defaultdict(
        lambda: "<missing>",
        {
            "SERVER_IP": SERVER_IP,
            "SERVER_IPV6": SERVER_IPV6,
            "USERNAME": extra_data.get("username", "{USERNAME}"),
            "user_id": extra_data.get("id", ""),
            "USER_ID": extra_data.get("id", ""),
            # the xray client email ("<id>.<username>") — the identity
            # include_db_users stamps on every client entry; NaiveProxy
            # link generation needs it because the Basic-auth username
            # falls back to exactly this value when none is set.
            "ACCOUNT_EMAIL": (
                f"{extra_data['id']}.{extra_data['username']}"
                if extra_data.get("id") is not None
                and extra_data.get("username") else "{ACCOUNT_EMAIL}"),
            "DATA_USAGE": readable_size(extra_data.get("used_traffic")),
            "DATA_LIMIT": data_limit,
            "DATA_LEFT": data_left,
            "DAYS_LEFT": days_left,
            "EXPIRE_DATE": expire_date,
            "JALALI_EXPIRE_DATE": jalali_expire_date,
            "TIME_LEFT": time_left,
            "STATUS_EMOJI": status_emoji,
            "STATUS_TEXT": status_text,
        },
    )

    return format_variables


def _safe_format(value, format_variables) -> str:
    """Bug hunt §4 M7: host/inbound strings are operator free text.

    ``format_map`` over a ``defaultdict("<missing>")`` survives unknown
    PLACEHOLDERS, but a malformed string — a lone ``{``, ``{x.y}``,
    ``{0}`` — raises (ValueError/AttributeError/IndexError), and because
    rendering loops over every host of every inbound, ONE bad host used
    to 500 the subscription fetch for every user on the inbound. A
    malformed template now renders as its raw literal text; well-formed
    templates are untouched.
    """
    if not isinstance(value, str):
        return value
    try:
        return value.format_map(format_variables)
    except (KeyError, IndexError, ValueError, AttributeError, TypeError):
        return value


def process_inbounds_and_tags(
        inbounds: dict,
        proxies: dict,
        format_variables: dict,
        conf: Union[
            V2rayShareLink,
            V2rayJsonConfig,
            SingBoxConfiguration,
            ClashConfiguration,
            ClashMetaConfiguration,
            OutlineConfiguration
        ],
        reverse=False,
        tag_order: list | None = None,
) -> Union[List, str]:
    _inbounds = []
    for protocol, tags in inbounds.items():
        for tag in tags:
            _inbounds.append((protocol, [tag]))
    index_dict = {proxy: index for index, proxy in enumerate(
        xray.config.inbounds_by_tag.keys())}
    if tag_order:
        # C-1 (§1.6): service members render in the service's rhost
        # order; tags the service does not name keep config order after.
        _rank = {tag: i for i, tag in enumerate(tag_order)}
        inbounds = sorted(
            _inbounds,
            key=lambda x: (_rank.get(x[1][0], len(_rank)),
                           index_dict.get(x[1][0], float('inf'))))
    else:
        inbounds = sorted(
            _inbounds, key=lambda x: index_dict.get(x[1][0], float('inf')))

    for protocol, tags in inbounds:
        settings = proxies.get(protocol)
        if not settings:
            continue

        format_variables.update({"PROTOCOL": protocol.name})
        for tag in tags:
            inbound = xray.config.inbounds_by_tag.get(tag)
            if not inbound:
                continue

            format_variables.update({"TRANSPORT": inbound["network"]})
            for host in xray.hosts.get(tag, []):
                # per-host copy: writing sid (or anything) onto the catalog
                # inbound mutated shared state — the first render shipped
                # sid= (copy predated the write) and later renders went
                # stale after a shortId rotation.
                host_inbound = inbound.copy()
                from app.portal.hostengine import select_rotation as _rot

                sni = ""
                sni_list = host["sni"] or inbound["sni"]
                if sni_list:
                    salt = secrets.token_hex(8)
                    sni = _rot(sni_list, host.get("sni_selection_mode"),
                               host.get("sni_selection_ttl"),
                               f"{host.get('remark')}|sni").replace("*", salt)

                if sids := inbound.get("sids"):
                    host_inbound["sid"] = random.choice(sids)
                else:
                    host_inbound.pop("sid", None)

                req_host = ""
                req_host_list = host["host"] or inbound["host"]
                if req_host_list:
                    salt = secrets.token_hex(8)
                    req_host = _rot(req_host_list,
                                    host.get("host_selection_mode"),
                                    host.get("host_selection_ttl"),
                                    f"{host.get('remark')}|host").replace("*", salt)

                address = ""
                address_list = host['address']
                if host['address']:
                    salt = secrets.token_hex(8)
                    address = _rot(address_list,
                                   host.get("address_selection_mode"),
                                   host.get("address_selection_ttl"),
                                   f"{host.get('remark')}|address").replace('*', salt)

                if host["path"] is not None:
                    path = _safe_format(host["path"], format_variables)
                else:
                    path = _safe_format(inbound.get("path", ""), format_variables)

                if host.get("use_sni_as_host", False) and sni:
                    req_host = sni

                host_inbound.update(
                    {
                        "port": host["port"] or inbound["port"],
                        "sni": sni,
                        "host": req_host,
                        "tls": inbound["tls"] if host["tls"] is None else host["tls"],
                        "alpn": host["alpn"] if host["alpn"] else None,
                        "path": path,
                        "fp": host["fingerprint"] or inbound.get("fp", ""),
                        "ais": host["allowinsecure"]
                        or inbound.get("allowinsecure", ""),
                        "mux_enable": host["mux_enable"],
                        "fragment_setting": host["fragment_setting"],
                        "noise_setting": host["noise_setting"],
                        "random_user_agent": host["random_user_agent"],
                    }
                )

                settings_dump = settings.model_dump()
                if (getattr(protocol, "value", protocol) in ("naive", "masque")
                        and not settings_dump.get("username")):
                    # the core authenticates this account as its email
                    # (include_db_users' client identity) — the link must
                    # present the same Basic username or it can never log in.
                    email = format_variables.get("ACCOUNT_EMAIL")
                    if email and email != "{ACCOUNT_EMAIL}":
                        settings_dump["username"] = email

                conf.add(
                    remark=_safe_format(host["remark"], format_variables),
                    address=_safe_format(address, format_variables),
                    inbound=host_inbound,
                    settings=settings_dump
                )

    return conf.render(reverse=reverse)


def encode_title(text: str) -> str:
    return f"base64:{base64.b64encode(text.encode()).decode()}"
