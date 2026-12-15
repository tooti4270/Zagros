"""Dynamic inbound-wizard blueprints — ONE source of truth for the
Core → Protocol → Transport → Security → fields flow.

History: the first wizard hardcoded a single fixed protocol list in
the dashboard, so switching cores changed nothing and asking for e.g. VLESS
over HTTPUpgrade was impossible. This module turns the matrix into data the
dashboard stepper renders directly, per core ID, honoring what each engine
actually supports.

The matrix is EMPIRICALLY PINNED: every offered
protocol × transport × security cell on xray/sing-box was rendered by the
real driver translator and validated against the real binary
(``xray run -test`` Xray 26.3.27, ``sing-box check`` 1.12.4):

* Xray: transports tcp/ws/httpupgrade/grpc/xhttp/mkcp — HTTP/2 and QUIC
  transports were REMOVED upstream ("migrated to XHTTP stream-one H2 & H3",
  old mKCP header/seed gone); REALITY only accepts VLESS/Trojan over
  RAW/XHTTP/gRPC; ss-2022 ciphers are refused here (legacy account material
  cannot be 2022 uPSKs — the sing-box core carries verified ss-2022).
* sing-box: no xhttp (Xray-only), no wireguard inbound (outbound-only in
  sing-box); shadowsocks has NO transport/tls sections at all; socks/mixed
  carry no TLS; naive REQUIRES TLS; generic quic transport requires TLS;
  2022-blake3-chacha20-poly1305 is Xray-only.

Anything not offered here still works through Advanced Mode (raw JSON), but
no matrix cell offered here may produce an unbootable config.

Shape consumed by the dashboard (JSON)::

    {
      "core_id": "singbox",
      "protocols": [{
        "id": "vless", "label": "VLESS", "default_port": 443,
        "transports": [{
          "id": "ws", "label": "WebSocket",
          "securities": [{
            "id": "tls", "label": "TLS",
            "fields": [FieldSpec, ...]
          }]
        }]
      }]
    }

FieldSpec: {key, label, type, required, default, options, placeholder, help,
            section, depends_on}
with type ∈ string|int|bool|select|multiselect|password|textarea|file.
``depends_on`` = {key: [allowed values]} — the field only applies (is shown
AND submitted) while every listed sibling holds one of the allowed values;
the dashboard drops dependent fields from the spec when the condition is not
met, so a hidden default can never contradict the visible choice.
Secrets are write-only (apply keeps the stored value when left blank).
"""
from __future__ import annotations

import secrets

from typing import Any

Field = dict[str, Any]
Security = dict[str, Any]
Transport = dict[str, Any]
Protocol = dict[str, Any]

# --------------------------------------------------------------------- #
# field libraries (reused across the matrix)
# --------------------------------------------------------------------- #

def _f(key: str, label: str, type_: str = "string", **kw: Any) -> Field:
    f: Field = {"key": key, "label": label, "type": type_}
    f.update({k: v for k, v in kw.items() if v is not None})
    return f


_FINGERPRINTS = ["chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"]
_ALPN = ["h2", "http/1.1", "h2,http/1.1", "h3"]

WS_FIELDS = [_f("path", "WebSocket path", placeholder="/ws", default="/ws", section="transport"),
             _f("host", "Host header", placeholder="cdn.example.com", section="transport"),
             _f("headers", "extra headers (one 'Name: value' per line)", "textarea",
                placeholder="X-Forwarded-For: 1.2.3.4\nSec-WebSocket-Protocol: chat",
                section="headers",
                help="merged into the ws handshake; the Host field above always "
                     "wins over a pasted Host line")]
HUP_FIELDS = [_f("path", "HTTPUpgrade path", placeholder="/up", default="/up", section="transport"),
              _f("host", "Host header", placeholder="cdn.example.com", section="transport")]
GRPC_FIELDS = [_f("service_name", "gRPC service name", placeholder="grpc-service", required=True, section="transport"),
               _f("authority", "authority (optional)", section="transport")]
GRPC_XRAY_EXTRA = [_f("multi_mode", "multiMode (separate up/down streams)", "bool",
                      default=False, section="transport",
                      help="xray grpcSettings.multiMode")]
# RAW/TCP HTTP camouflage (xray tcpSettings.header.type =
# "http"): a real request/response pair Xray serves, NOT decoration. Every
# HTTP fact depends on header_type = http: the dashboard shows and submits
# them only for that choice, and the translator treats the schema defaults
# (GET / 200 / OK / no headers) as "not set" under header_type = none, so a
# plain RAW inbound never trips over values it never asked for.
_TCP_HTTP_ONLY = {"header_type": ["http"]}
XRAY_TCP_HTTP_FIELDS = [
    _f("header_type", "RAW/TCP header", "select", options=["none", "http"],
       default="none", section="transport",
       help="'http' makes the listener camouflage as an HTTP server "
            "(tcpSettings.header.type)"),
    _f("path", "camouflage request path(s)", placeholder="/", default="/",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="comma separated, each starting with '/'"),
    _f("host", "camouflage Host header", placeholder="www.example.com",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="added to the request headers (a pasted Host line wins)"),
    _f("http_method", "camouflage request method", placeholder="GET", default="GET",
       section="headers", depends_on=_TCP_HTTP_ONLY),
    _f("request_headers", "request headers (one 'Name: value' per line)", "textarea",
       placeholder="Accept: */*\nUser-Agent: curl/8.0", section="headers",
       depends_on=_TCP_HTTP_ONLY,
       help="the Host field (if set) is added"),
    _f("response_status", "response status code", "int", default=200, placeholder="200",
       section="headers", depends_on=_TCP_HTTP_ONLY),
    _f("response_reason", "response reason phrase", placeholder="OK", default="OK",
       section="headers", depends_on=_TCP_HTTP_ONLY),
    _f("response_headers", "response headers (one 'Name: value' per line)", "textarea",
       placeholder="Server: nginx\nContent-Type: text/html", section="headers",
       depends_on=_TCP_HTTP_ONLY),
]
# schema defaults of the dependent HTTP facts — what a spec carries when the
# operator never touched the camouflage fields (used by the xray translator
# to tell "left at default" from "explicitly asked for").
XRAY_TCP_HTTP_DEFAULTS = {
    f["key"]: f.get("default") for f in XRAY_TCP_HTTP_FIELDS if f.get("depends_on")
}
# sing-box http transport verb + header map (its V2Ray-transport http struct
# carries method/host/path/headers; method/headers were missing here)
SINGBOX_HTTP_EXTRA = [
    _f("http_method", "HTTP method", placeholder="GET", section="transport"),
    _f("headers", "extra headers (one 'Name: value' per line)", "textarea",
       placeholder="Accept: */*", section="headers"),
]
# sing-box TCP (raw) HTTP camouflage — the same wizard as xray's RAW/TCP
# header (v1.0.3): sing-box has no tcpSettings.header; its equivalent is
# the V2Ray ``http`` transport (plain HTTP/1.1 without TLS, HTTP/2 under
# TLS), which verifies host/path/method and echoes the headers back. The
# fields therefore mirror the xray request side one-to-one and the
# translator emits ``transport: {type: http, host, path, method, headers}``
# for header_type = http. There is NO response side in sing-box (status /
# reason / response headers are xray-only) — those are deliberately not
# offered here rather than accepted and dropped.
SINGBOX_TCP_HTTP_FIELDS = [
    _f("header_type", "RAW/TCP header", "select", options=["none", "http"],
       default="none", section="transport",
       help="'http' makes the listener camouflage as an HTTP server "
            "(sing-box http transport: HTTP/1.1 without TLS, HTTP/2 under "
            "TLS). Reachable from sing-box based clients (mihomo too, under "
            "TLS); Xray-core clients removed this transport upstream."),
    _f("path", "camouflage request path", placeholder="/", default="/",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="one path starting with '/' (sing-box verifies it)"),
    _f("host", "camouflage Host header", placeholder="www.example.com",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="sing-box verifies the Host of every request when set"),
    _f("http_method", "camouflage request method (verified)", placeholder="any",
       section="headers", depends_on=_TCP_HTTP_ONLY,
       help="leave empty to accept any verb. sing-box REFUSES every other "
            "method (HTTP 404) once one is set, share links cannot carry the "
            "verb and sing-box/xray clients send PUT by default — set it only "
            "when every client uses the panel's sing-box profile"),
    _f("request_headers", "request headers (one 'Name: value' per line)", "textarea",
       placeholder="Accept: */*\nUser-Agent: curl/8.0", section="headers",
       depends_on=_TCP_HTTP_ONLY,
       help="sent by the client and written back into the response"),
]
SINGBOX_TCP_HTTP_DEFAULTS = {
    f["key"]: f.get("default") for f in SINGBOX_TCP_HTTP_FIELDS if f.get("depends_on")
}
XHTTP_FIELDS = [_f("path", "XHTTP path", placeholder="/xh", default="/xh", section="transport"),
                _f("host", "Host header", placeholder="cdn.example.com", section="transport"),
                _f("mode", "mode", "select", options=["auto", "packet-up", "stream-up", "stream-one"],
                   default="auto", section="transport")]
H2_FIELDS = [_f("path", "HTTP/2 path", placeholder="/h2", default="/h2", section="transport"),
             _f("host", "HTTP/2 host", placeholder="cdn.example.com", section="transport")]
MKCP_FIELDS = [_f("mtu", "MTU", "int", default=1350, placeholder="1350", section="transport"),
               _f("tti", "TTI (ms)", "int", default=50, placeholder="50", section="transport"),
               _f("congestion", "congestion control", "bool", default=False, section="transport",
                  help="Header/seed were removed upstream (migrated to finalmask); "
                       "this is the pure mKCP UDP transport.")]

SNI_FIELD = _f("sni", "SNI / certificate name", placeholder="panel.example.com", required=True, section="tls")
ALPN_FIELD = _f("alpn", "ALPN", "multiselect", options=_ALPN, default=["h2", "http/1.1"], section="tls")
TLS_UPLOAD_FIELDS = [
    _f("certificate", "certificate (PEM)", "file", section="certificate",
       help="Paste a PEM certificate, or leave blank and the panel generates a "
            "self-signed one — upload a real pair for production domains."),
    _f("certificate_key", "private key (PEM)", "file", section="certificate",
       help="Paste the matching PEM private key (never stored in the studio "
            "document — written 0600 into the core's cert dir)."),
    # Mode B(path): reference PEM files on the panel host —
    # validated with the same rules as pasted content, never copied, never
    # registered in the Certificates store.
    _f("certificate_path", "certificate file path (on this server)", section="certificate",
       placeholder="/etc/letsencrypt/live/example.com/fullchain.pem",
       help="used with the key path below — takes precedence over pasted content"),
    _f("certificate_key_path", "private key file path (on this server)", section="certificate",
       placeholder="/etc/letsencrypt/live/example.com/privkey.pem",
       help="must match the certificate file (validated before applying)"),
]
REALITY_FIELDS = [
    _f("sni", "camouflage target (dest/SNI)", placeholder="www.microsoft.com", required=True, section="reality",
       help="The server masquerades as this TLS site; it must be TLSv1.3 + h2 capable."),
    _f("fingerprint", "client fingerprint", "select", options=_FINGERPRINTS, default="chrome", section="reality",
       help="The REALITY keypair and shortId are generated automatically "
            "with the inbound and kept across edits — customer configs "
            "stay valid. (No public-key field: a pasted public key "
            "without its private half can never work; the stored "
            "public_key is derived from the persisted private key.)"),
]
FLOW_FIELD = _f("flow", "flow", "select",
                options=["xtls-rprx-vision"], required=False, section="advanced",
                help="recommended for VLESS + TCP + TLS/REALITY")

# VLESS Encryption (mlkem768x25519plus, Xray >= 25.9.5; the NAIVE track
# carries 26.11.9). Quality knob = the appearance mode; keys are
# auto-generated per inbound and kept across edits. Help text must NOT
# sell it as anti-DPI: it protects against config leakage (a leaked
# client config cannot decrypt recorded traffic — per-connection
# ephemeral keys), it does not hide the protocol from filtering.
_VLESS_ENC_ON = {"vless_encryption": ["native", "xorpub", "random"]}
_VLESS_ENC_HELP = (
    "mlkem768x25519plus — encrypts the VLESS stream itself with "
    "per-connection ephemeral keys. It protects you if a client config "
    "leaks (recorded traffic stays unreadable); it is NOT anti-filtering "
    "camouflage. native = plain handshake · xorpub = handshake keys "
    "masked · random = handshake looks like random bytes. Keys are "
    "generated automatically and kept when you edit. Clients: current "
    "v2rayNG / Hiddify / Streisand (encryption= in the link).")


def _vless_encryption_fields(*, mandatory: bool = False) -> list[Field]:
    return [
        _f("vless_encryption", "VLESS Encryption", "select",
           options=(["native", "xorpub", "random"] if mandatory
                    else ["none", "native", "xorpub", "random"]),
           default="native" if mandatory else "none",
           section="protocol",
           help=("mandatory on XDRIVE (the storage provider can read "
                 "every object; this is what keeps traffic from it). "
                 + _VLESS_ENC_HELP) if mandatory else _VLESS_ENC_HELP),
        _f("vless_encryption_ticket", "0-RTT ticket lifetime (seconds)",
           "int", default=600, placeholder="600", section="advanced",
           depends_on=_VLESS_ENC_ON,
           help="how long a client may reuse a 0-RTT ticket"),
        _f("vless_decryption", "decryption string (blank = auto-generated, kept on edit)",
           "password", section="advanced", depends_on=_VLESS_ENC_ON,
           placeholder="mlkem768x25519plus.native.600s.…",
           help="paste an `xray vlessenc` server string to bring your own "
                "keys; blank mints one for this inbound and reuses it"),
        _f("vless_encryption_client", "client encryption string (only for ML-KEM auth)",
           "password", section="advanced", depends_on=_VLESS_ENC_ON,
           placeholder="mlkem768x25519plus.native.0rtt.…",
           help="needed only when the pasted decryption uses ML-KEM-768 "
                "authentication — its client half cannot be derived; "
                "X25519 pairs derive automatically"),
    ]


# XDRIVE: Xray's storage transport — client and server never connect,
# they exchange objects through Google Drive / S3 / an HTTP template /
# a local folder. Slow and quota-bound: a last resort for when every
# route to the server is blocked but the storage service is reachable.
_XDRIVE_DRIVE = {"xdrive_service": ["google-drive"]}
_XDRIVE_S3 = {"xdrive_service": ["s3"]}
_XDRIVE_TEMPLATE = {"xdrive_service": ["template"]}
_XDRIVE_SECRET_SERVICES = {"xdrive_service": ["google-drive", "s3", "template"]}
XDRIVE_FIELDS = [
    _f("xdrive_service", "storage service", "select",
       options=["google-drive", "s3", "template", "local"],
       default="google-drive", section="transport",
       help="traffic travels as files in this storage — the client never "
            "connects to this server. Slow (hundreds of ms) and bound by "
            "the storage quota: a last resort, not daily traffic. The "
            "port above is unused by XDRIVE (no socket is opened). "
            "Clients: Hiddify / mihomo-fork apps or the Xray JSON "
            "subscription — v2rayNG has no XDRIVE."),
    _f("xdrive_remote_folder", "remote folder / prefix", section="transport",
       placeholder="Drive folder id · S3 key prefix · local path",
       depends_on={"xdrive_service": ["google-drive", "s3", "local"]},
       help="google-drive: the folder id (last part of its URL) · s3: a "
            "relative key prefix like xdrive/tunnel1 · local: a folder "
            "both sides can see (test stands only)"),
    _f("xdrive_secret1", "secret 1", "password", section="transport",
       depends_on=_XDRIVE_SECRET_SERVICES,
       help="google-drive: OAuth client id · s3: access key id · "
            "template: {secret0}"),
    _f("xdrive_secret2", "secret 2", "password", section="transport",
       depends_on=_XDRIVE_SECRET_SERVICES,
       help="google-drive: OAuth client secret · s3: secret access key "
            "· template: {secret1}"),
    _f("xdrive_secret3", "secret 3 (optional for s3/template)", "password",
       section="transport", depends_on=_XDRIVE_SECRET_SERVICES,
       help="google-drive: refresh token (required) · s3: session token "
            "(optional) · template: {secret2}. Warning: every client "
            "config carries these storage secrets — use a dedicated "
            "storage account/bucket for XDRIVE only"),
    _f("xdrive_s3_endpoint", "S3 endpoint", section="transport",
       placeholder="https://s3.example.com", depends_on=_XDRIVE_S3),
    _f("xdrive_s3_bucket", "S3 bucket", section="transport",
       placeholder="my-bucket", depends_on=_XDRIVE_S3),
    _f("xdrive_s3_region", "S3 region", section="advanced",
       placeholder="us-east-1", default="us-east-1", depends_on=_XDRIVE_S3),
    _f("xdrive_s3_path_style", "S3 path-style addressing", "bool",
       default=True, section="advanced", depends_on=_XDRIVE_S3,
       help="off = virtual-hosted (bucket.endpoint)"),
    _f("xdrive_template", "template JSON (put/get/delete/list)", "textarea",
       section="advanced", depends_on=_XDRIVE_TEMPLATE,
       placeholder='{"flatten":true,"auth":{"type":"basic",'
                   '"username":"{secret0}","password":"{secret1}"},'
                   '"put":{"method":"PUT","url":"https://dav.example.com/{folder}/{name}"},'
                   '"get":{"method":"GET","url":"https://dav.example.com/{folder}/{name}"},'
                   '"delete":{"method":"DELETE","url":"https://dav.example.com/{folder}/{name}"},'
                   '"list":{"method":"PROPFIND","url":"https://dav.example.com/{folder}/",'
                   '"headers":{"Depth":"1"},'
                   '"namesRegex":"<d:href>[^<]*/([^/<]+)</d:href>"}}',
       help="Xray template object: four operations, {folder}/{name}/"
            "{secret0}… substitutions, list needs namesRegex"),
    _f("xdrive_segment_bytes", "segment bytes", "int", section="advanced",
       placeholder="524288"),
    _f("xdrive_flush_interval_ms", "flush interval (ms)", "int",
       section="advanced", placeholder="20"),
    _f("xdrive_poll_interval_ms", "poll interval (ms)", "int",
       section="advanced", placeholder="50"),
    _f("xdrive_max_poll_interval_ms", "max poll interval (ms)", "int",
       section="advanced", placeholder="500"),
    _f("xdrive_eager_window_ms", "eager window (ms)", "int",
       section="advanced", placeholder="2000",
       help="how long polling stays fast after the last traffic; "
            "10000 feels better for web browsing"),
    _f("xdrive_concurrency", "concurrency", "int", section="advanced",
       placeholder="8"),
]


def _ss_field(*, allow_2022: bool) -> Field:
    options = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
               "xchacha20-ietf-poly1305"]
    if allow_2022:
        options = ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", *options]
    return _f("method", "cipher", "select", required=True, options=options,
              default=options[0], section="general")


def _sec(id_: str, label: str, fields: list[Field]) -> Security:
    return {"id": id_, "label": label, "fields": fields}


def _tr(id_: str, label: str, securities: list[Security]) -> Transport:
    return {"id": id_, "label": label, "securities": securities}


def _proto(
    id_: str, label: str, default_port: int, transports: list[Transport],
    *, fixed_port: bool = False, availability: str = "supported",
    reason: str | None = None, security_class: str | None = None,
) -> Protocol:
    return {
        "id": id_, "label": label, "default_port": default_port,
        "fixed_port": fixed_port, "transports": transports,
        "availability": availability, "reason": reason,
        "security_class": security_class,
    }


def _none(extra: list[Field] | None = None) -> Security:
    return _sec("none", "None", list(extra or []))


def _tls(extra: list[Field] | None = None) -> Security:
    return _sec("tls", "TLS", [SNI_FIELD, ALPN_FIELD, *TLS_UPLOAD_FIELDS, *(extra or [])])


def _reality() -> Security:
    return _sec("reality", "REALITY", [*REALITY_FIELDS, FLOW_FIELD])


# --------------------------------------------------------------------- #
# transport builders per engine (the verified matrices)
# --------------------------------------------------------------------- #

def _xray_transports(*, reality: bool, tls_only: bool = False,
                     none_too: bool = True,
                     vless_encryption: bool = False) -> list[Transport]:
    """Verified Xray matrix: REALITY only on RAW/XHTTP/gRPC."""
    out: list[Transport] = []
    for tid, label, fields in (
        ("tcp", "TCP (raw)", XRAY_TCP_HTTP_FIELDS),
        ("ws", "WebSocket", None),
        ("httpupgrade", "HTTPUpgrade", None),
        ("grpc", "gRPC", GRPC_XRAY_EXTRA),
        ("xhttp", "XHTTP", None),
        ("mkcp", "mKCP (UDP)", MKCP_FIELDS),
    ):
        secs: list[Security] = []
        if reality and tid in ("tcp", "xhttp", "grpc"):
            secs.append(_reality())
        if tls_only:
            secs.append(_tls())
        elif none_too:
            secs += [_tls(), _none()]
        else:
            secs.append(_none())
        if fields:
            for s in secs:
                s["fields"] = [*fields, *s["fields"]]
        if vless_encryption:
            for s in secs:
                s["fields"] = [*s["fields"], *_vless_encryption_fields()]
        out.append(_tr(tid, label, secs))
    if vless_encryption:
        # XDRIVE (storage transport): VLESS-only, encryption mandatory,
        # no flow, no REALITY/TLS cell — the storage requests carry
        # their own TLS from the service URL/template.
        out.append(_tr("xdrive", "XDRIVE (storage: Drive/S3/template)", [
            _none([*XDRIVE_FIELDS,
                   *_vless_encryption_fields(mandatory=True)]),
        ]))
    return out


def _singbox_proxy_transports(*, reality: bool, none_too: bool = True) -> list[Transport]:
    """Verified sing-box matrix (vless/vmess/trojan): quic only under TLS/REALITY.
    TCP (raw) carries the same HTTP-camouflage wizard as xray (v1.0.3)."""
    out: list[Transport] = []
    for tid, label, extra in (
        ("tcp", "TCP (raw)", SINGBOX_TCP_HTTP_FIELDS),
        ("ws", "WebSocket", None),
        ("httpupgrade", "HTTPUpgrade", None),
        ("grpc", "gRPC", None),
        ("http", "HTTP/2", SINGBOX_HTTP_EXTRA),
    ):
        if reality:
            secs = [_reality(), _tls()] + ([_none()] if none_too else [])
        else:
            secs = [_tls()] + ([_none()] if none_too else [])
        if extra:
            for s in secs:
                s["fields"] = [*extra, *s["fields"]]
        out.append(_tr(tid, label, secs))
    # generic quic transport exists but REFUSES to boot without TLS
    secs_q = [_tls()] + ([_reality()] if reality else [])
    out.append(_tr("quic", "QUIC", secs_q))
    return out


# --------------------------------------------------------------------- #
# xray (Xray-core)
# --------------------------------------------------------------------- #

def _xray_blueprint() -> list[Protocol]:
    return [
        _proto("vless", "VLESS", 443,
               _xray_transports(reality=True, vless_encryption=True)),
        _proto("vmess", "VMess", 8443, _xray_transports(reality=False)),
        _proto("trojan", "Trojan", 8443,
               [t for t in _xray_transports(reality=True, tls_only=True)]),
        _proto("shadowsocks", "Shadowsocks", 8388,
               [_tr(t["id"], t["label"],
                    [_tls([*(MKCP_FIELDS if t["id"] == "mkcp" else []),
                           _ss_field(allow_2022=False)]),
                     _none([*(MKCP_FIELDS if t["id"] == "mkcp" else []),
                            _ss_field(allow_2022=False)])])
                for t in _xray_transports(reality=False)]),
        _proto("socks", "SOCKS5 proxy", 1080, [
            _tr("tcp", "TCP (local proxy)", [
                _tls(), _none([
                    _f("auth", "authentication", "select",
                       options=["noauth", "password"], default="noauth"),
                    _f("username", "username (when password auth)"),
                    _f("password", "password (when password auth)", "password"),
                ]),
            ]),
        ]),
        _proto("http", "HTTP proxy", 8080, [
            _tr("tcp", "TCP (local proxy)", [
                _tls(), _none([
                    _f("username", "username (optional)"),
                    _f("password", "password (optional)", "password"),
                ]),
            ]),
        ]),
        _proto("naive", "NaiveProxy", 8446, [
            _tr("naive", "NaiveProxy (H2/H3 over TLS)", [_tls([
                _f("naive_network", "wire", "select",
                   options=["tcp", "udp", "tcp,udp"], default="tcp",
                   section="protocol",
                   help="tcp = HTTP/2 over TLS · udp = HTTP/3 over QUIC · "
                        "tcp,udp = both on this port. The core owns the "
                        "transport; this field is the single source of truth."),
                _f("realm", "auth realm (optional)", section="protocol",
                   placeholder="Proxy",
                   help="name shown in the 407 Proxy-Authenticate challenge"),
                _f("masquerade_type", "masquerade (decoy site)", "select",
                   options=["404", "file", "proxy", "string"], default="404",
                   section="masquerade",
                   help="what an unauthenticated probe sees instead of a "
                        "proxy: 404 = plain not-found · file = serve a "
                        "directory · proxy = mirror a real site · string = "
                        "a fixed response body"),
                _f("masquerade_file", "directory to serve", section="masquerade",
                   placeholder="/var/www/html",
                   depends_on={"masquerade_type": ["file"]}),
                _f("masquerade_url", "site to mirror", section="masquerade",
                   placeholder="https://www.example.com",
                   depends_on={"masquerade_type": ["proxy"]}),
                _f("masquerade_rewrite_host", "rewrite Host to the mirrored site",
                   "bool", default=False, section="masquerade",
                   depends_on={"masquerade_type": ["proxy"]}),
                _f("masquerade_insecure", "skip verification of the mirrored site's certificate",
                   "bool", default=False, section="masquerade",
                   depends_on={"masquerade_type": ["proxy"]}),
                _f("masquerade_string", "response body", "textarea",
                   section="masquerade",
                   depends_on={"masquerade_type": ["string"]}),
                _f("masquerade_headers", "response headers (one 'Name: value' per line)",
                   "textarea", section="masquerade",
                   depends_on={"masquerade_type": ["string"]}),
                _f("masquerade_status_code", "response status code", "int",
                   placeholder="200", section="masquerade",
                   depends_on={"masquerade_type": ["string"]}),
            ])]),
        ], security_class="tls"),
        _proto("masque", "MASQUE (CONNECT-IP)", 8445, [
            _tr("masque", "MASQUE — HTTP/3 + HTTP/2 (CONNECT-IP)", [_tls([
                _f("masque_mode", "wire", "select",
                   options=["both", "h3", "h2"], default="both",
                   section="general",
                   help="both = HTTP/3 (UDP, gaming) and HTTP/2 (TCP, "
                        "works where UDP is blocked) on the same port · "
                        "h3 = HTTP/3 only · h2 = HTTP/2 only. Needs "
                        "Xray 26.9.30+ (the NAIVE track carries it). "
                        "Clients: v2rayNG 2.4.5+ manual MASQUE profile "
                        "or Xray JSON — MASQUE has no share link."),
                _f("path", "CONNECT-IP path", section="advanced",
                   placeholder="/.well-known/masque/ip/*/*/",
                   default="/.well-known/masque/ip/*/*/",
                   help="URI template; must match the client exactly"),
                _f("masque_address", "tunnel address pool",
                   section="advanced", placeholder="10.99.0.1/24",
                   default="10.99.0.1/24",
                   help="first address is the server's, the rest are "
                        "leased to tunnels; one IPv4 and/or one IPv6 "
                        "prefix, comma separated"),
                _f("masque_mtu", "tunnel MTU", "int", section="advanced",
                   placeholder="1280", default=1280,
                   help="1280 is the core default and safe on lossy "
                        "paths"),
            ])]),
        ], security_class="tls"),
        _proto("hysteria", "Hysteria 2 (Xray)", 4431, [
            _tr("hysteria", "Hysteria 2 — QUIC (UDP)", [_tls([
                _f("hysteria_udp_idle_timeout", "UDP idle timeout (s)",
                   "int", section="advanced", placeholder="60",
                   default=60,
                   help="how long an idle UDP session is kept"),
                _f("hysteria_masquerade_url", "masquerade URL (optional)",
                   section="advanced",
                   placeholder="https://www.bing.com",
                   help="non-Hysteria traffic is answered like this site"),
            ])]),
        ], security_class="tls"),
        _proto("tunnel", "Tunnel (port-forward)", 8054, [
            _tr("tcp", "TCP+UDP forward", [
                _none([
                    _f("rewrite_address", "target address",
                       placeholder="1.1.1.1",
                       help="every connection is rewritten to this "
                            "address; for a DNS relay use a resolver "
                            "IP with target port 53"),
                    _f("rewrite_port", "target port", "int",
                       placeholder="53"),
                    _f("port_map", "port map (one 53=1.1.1.1:53 per line)",
                       "textarea", section="advanced",
                       help="per-port targets; overrides the single "
                            "target for the listed ports"),
                    _f("allowed_network", "allowed network", "select",
                       options=["tcp,udp", "tcp", "udp"],
                       default="tcp,udp", section="advanced"),
                    _f("follow_redirect", "follow redirect (transparent)",
                       "bool", default=False, section="advanced",
                       help="use the original destination from "
                            "iptables REDIRECT/TPROXY instead of a "
                            "fixed target"),
                ]),
            ]),
        ]),
        _proto("mixed", "Mixed (SOCKS+HTTP)", 1082, [
            _tr("tcp", "TCP+UDP proxy", [
                _none([
                    _f("auth", "authentication", "select",
                       options=["password", "noauth"],
                       default="password",
                       help="static account; per-user Mixed lives on "
                            "the sing-box core"),
                    _f("username", "username"),
                    _f("password", "password", "password"),
                    _f("udp", "UDP (SOCKS5 UDP associate)", "bool",
                       default=True, section="advanced"),
                ]),
            ]),
        ]),
        _proto("wireguard", "WireGuard (Xray)", 51823, [
            _tr("tcp", "WireGuard (UDP)", [
                _none([
                    _f("wg_peers",
                       "peers (one publicKey,allowedIP per line, or JSON)",
                       "textarea",
                       placeholder="PUBLICKEY,10.201.0.2/32",
                       help="static peers, exactly like Rebecca "
                            "wireguard-xray; per-user WireGuard lives "
                            "on the WireGuard core"),
                    _f("wg_secret_key", "server secret key (blank = auto)",
                       "password", section="advanced",
                       help="blank mints one key and keeps it across "
                            "edits"),
                    _f("wg_mtu", "MTU", "int", section="advanced",
                       placeholder="1420", default=1420),
                    _f("wg_dns", "DNS (optional)", section="advanced",
                       placeholder="1.1.1.1"),
                    _f("wg_no_kernel_tun", "userspace (no kernel TUN)",
                       "bool", default=True, section="advanced"),
                ]),
            ]),
        ]),
        _proto("tun", "TUN device (server)", 0, [
            _tr("tcp", "TUN device (no listener)", [
                _none([
                    _f("tun_name", "interface name", placeholder="xray0",
                       default="xray0",
                       help="created on the server; traffic entering "
                            "it follows the routing rules"),
                    _f("tun_gateway", "gateway CIDR(s)",
                       placeholder="10.200.0.1/24",
                       help="comma separated; the device address(es)"),
                    _f("tun_dns", "DNS server(s)", section="advanced",
                       placeholder="1.1.1.1"),
                    _f("tun_mtu", "MTU", "int", section="advanced",
                       placeholder="1500", default=1500),
                    _f("tun_desc", "description (optional)",
                       section="advanced"),
                ]),
            ]),
        ]),
        _proto("dokodemo-door", "Dokodemo (port-forward · DNS relay)", 8053, [
            _tr("tcp", "TCP+UDP forward", [
                _tls(), _none([
                    _f("address", "target address", placeholder="1.1.1.1",
                       required=True,
                       help="For a DNS relay use a resolver IP with target port 53."),
                    _f("target_port", "target port", "int", default=53, required=True),
                ]),
            ]),
        ]),
    ]


# --------------------------------------------------------------------- #
# sing-box
# --------------------------------------------------------------------- #

def _proxy_user_fields(*, required: bool) -> list[Field]:
    """Wizard-level proxy credential pair. Real users are PANEL accounts
    assigned through core access (v1.0.3: every sing-box protocol accepts
    them); this pair is only a bootstrap identity for a listener nobody is
    assigned to yet — hence never required anymore (``required`` kept for
    the blueprint contract; ``True`` only tightens the label)."""
    hint = ("bootstrap identity while no panel user is assigned; assigned "
            "users authenticate with their own credentials")
    return [
        _f("username", "username (optional)", help=hint),
        _f("password", "password (optional)", "password", help=hint),
    ]


def _hy2_fields() -> list[Field]:
    return [
        _f("up_mbps", "up (Mbps)", "int", placeholder="0 = unlimited"),
        _f("down_mbps", "down (Mbps)", "int", placeholder="0 = unlimited"),
        _f("obfs", "obfs password", "password",
           help="salamander obfuscation; blank = disabled/unchanged"),
        _f("masquerade", "masquerade URL", placeholder="https://www.bing.com",
           help="non-hysteria traffic is answered like this site"),
    ]


def _hy2_protocol() -> Protocol:
    return _proto("hysteria2", "Hysteria 2", 4430, [
        _tr("quic", "QUIC (UDP)", [_tls(_hy2_fields())]),
    ])


def _tuic_protocol() -> Protocol:
    return _proto("tuic", "TUIC v5", 5443, [
        _tr("quic", "QUIC (UDP)", [_tls([
            _f("congestion_control", "congestion control", "select",
               options=["bbr", "cubic", "new_reno"], default="bbr"),
            _f("zero_rtt", "0-RTT handshake", "bool", default=False),
        ])]),
    ])


def _singbox_blueprint() -> list[Protocol]:
    return [
        _proto("vless", "VLESS", 443, _singbox_proxy_transports(reality=True)),
        _proto("vmess", "VMess", 8443, _singbox_proxy_transports(reality=False)),
        _proto("trojan", "Trojan", 8443,
               _singbox_proxy_transports(reality=True, none_too=False)),
        _proto("shadowsocks", "Shadowsocks", 8388, [
            _tr("tcp", "TCP+UDP (in-protocol)", [_none([_ss_field(allow_2022=True)])]),
        ]),
        _proto("socks", "SOCKS5 proxy", 1080, [
            _tr("tcp", "TCP (local proxy)", [_none(_proxy_user_fields(required=False))]),
        ]),
        _proto("http", "HTTP proxy", 8080, [
            _tr("tcp", "TCP (local proxy)", [
                _tls(_proxy_user_fields(required=False)),
                _none(_proxy_user_fields(required=False)),
            ]),
        ]),
        _proto("mixed", "Mixed (SOCKS+HTTP)", 1081, [
            _tr("tcp", "TCP (local proxy)", [_none(_proxy_user_fields(required=False))]),
        ]),
        _proto("naive", "NaiveProxy", 8446, [
            _tr("quic", "HTTPS/2 (implicit)", [_tls(_proxy_user_fields(required=False))]),
        ]),
        _proto("anytls", "AnyTLS", 8447, [
            _tr("tcp", "TCP", [_tls([
                _f("password", "listener password", "password", required=True,
                   help="keeps the listener bound while no panel user is "
                        "assigned (sing-box refuses an anytls inbound without "
                        "users); assigned users get their own passwords"),
                _f("padding_scheme", "padding scheme", "textarea",
                   placeholder="stop=8\n0=30-30\n1=100-400",
                   help="one per line, AnyTLS padding grammar (optional)"),
            ])]),
        ]),
        _proto("shadowtls", "ShadowTLS v3", 8448, [
            _tr("tcp", "TCP — real TLS handshake face", [_none([
                _f("handshake_host", "handshake site (the face clients see)",
                   "select", required=True,
                   options=["www.microsoft.com", "www.apple.com",
                            "www.icloud.com", "www.amazon.com",
                            "www.bing.com", "www.yahoo.com"],
                   default="www.microsoft.com", section="general",
                   help="the real TLS site whose handshake is borrowed — "
                        "pick a stable, unblocked big site; this is the "
                        "one quality knob. Inner layer is fixed "
                        "Shadowsocks. Clients: Hiddify / sing-box "
                        "apps (v2rayNG does NOT support ShadowTLS). "
                        "Suspending a user restarts the sing-box "
                        "process, so other sing-box users reconnect "
                        "briefly."),
                _f("password", "listener password", "password", required=True,
                   help="keeps the listener bound while no panel user is "
                        "assigned; assigned users get their own "
                        "ShadowTLS passwords"),
                _f("handshake_custom_host", "custom handshake site (overrides list)",
                   section="advanced",
                   placeholder="www.example.com",
                   help="bare hostname of a TLS1.3 site you trust to stay up"),
                _f("handshake_port", "handshake site port", "int",
                   default=443, section="advanced"),
                _f("strict_mode", "strict mode (anti-probing)", "bool",
                   default=True, section="advanced",
                   help="v3 strict mode: probes without a valid user "
                        "password are relayed to the real site"),
            ])]),
        ]),
        _proto("snell", "Snell v5", 8449, [
            _tr("tcp", "TCP — Surge protocol, random-looking stream", [_none([
                _f("password", "server PSK", "password", required=True,
                   help="the shared Snell pre-shared key every link "
                        "carries; assigned users ALSO authenticate with "
                        "their own userkey (auto-generated per user). "
                        "Needs sing-box 1.14+ (vendored build). Clients: "
                        "sing-box apps / Hiddify (sing-box format); "
                        "Clash/mihomo and v2rayNG cannot express the "
                        "per-user key. Suspending a user restarts the "
                        "sing-box process, so other sing-box users "
                        "reconnect briefly."),
                _f("obfs_mode", "obfuscation", "select",
                   options=["none", "http"], default="none",
                   section="general",
                   help="http wraps the stream start in a fake HTTP "
                        "request; none is the plain random-looking "
                        "Snell stream"),
                _f("obfs_host", "obfuscation host (http mode)",
                   section="advanced", placeholder="bing.com",
                   help="Host header of the fake HTTP request; blank "
                        "uses bing.com"),
            ])]),
        ]),
        _hy2_protocol(),
        _tuic_protocol(),
    ]


# --------------------------------------------------------------------- #
# OS-level engines (single-listener studio contracts)
# --------------------------------------------------------------------- #

def _awg_fields() -> list[Field]:
    """AmneziaWG fields: ONE quality knob + collapsed advanced params.

    Everyday surface = the gaming/stealth preset (plus MTU/DNS in the
    protocol section). Every obfuscation parameter lives in section
    'obfuscation', which the form renders inside Advanced — the operator's
    anti-clutter law. 3.1-only fields (S3/S4, I1-I5, header
    protection) are stored dormant while 1.0 is installed and take
    effect when the core version is switched to 3.1; delivered
    configs only ever carry the installed generation's set.
    H1-H4 default 0 = minted once on apply, stable afterwards.
    """
    adv = "obfuscation"
    return [
        _f("awg_preset", "AmneziaWG profile", "select",
           options=["gaming", "stealth", "custom"], default="gaming",
           section="protocol",
           help="gaming = low junk/padding, latency first; stealth = "
                "stronger hiding, more bytes; custom = hand-tuned "
                "advanced values below. Changing the profile rewrites "
                "the advanced values; editing them by hand needs "
                "'custom' (or an unchanged profile on edit)."),
        _f("jc", "Jc — junk packet count", "int", default=3, section=adv,
           help="0..128; junk packets sent before the handshake"),
        _f("jmin", "Jmin — junk min size", "int", default=8, section=adv,
           help="must be smaller than Jmax"),
        _f("jmax", "Jmax — junk max size", "int", default=40, section=adv,
           help="up to 1280"),
        _f("s1", "S1 — init packet junk size", "int", default=15, section=adv,
           help="must match on server and clients; S1 + 56 must differ "
                "from S2; >= 12 enables 3.1 header protection"),
        _f("s2", "S2 — response packet junk size", "int", default=15, section=adv,
           help="must match on server and clients; >= 12 for header protection"),
        _f("s3", "S3 — cookie packet junk size (3.1)", "int", default=15,
           section=adv,
           help="AmneziaWG 3.1 only; stored dormant on 1.0"),
        _f("s4", "S4 — data packet junk size (3.1)", "int", default=12,
           section=adv,
           help="AmneziaWG 3.1 only; pads EVERY data packet (0..32), "
                "larger values eat MTU"),
        _f("h1", "H1 — magic header (init)", "int", default=0, section=adv,
           help="0 = auto-generate on apply; must match on server and clients"),
        _f("h2", "H2 — magic header (response)", "int", default=0, section=adv,
           help="0 = auto-generate on apply; unique among H1-H4"),
        _f("h3", "H3 — magic header (cookie)", "int", default=0, section=adv,
           help="0 = auto-generate on apply; unique among H1-H4"),
        _f("h4", "H4 — magic header (data)", "int", default=0, section=adv,
           help="0 = auto-generate on apply; unique among H1-H4"),
        _f("i1", "I1 — signature packet (3.1)", default="<r 64>",
           section=adv, placeholder="<b 0xc000000001><r 64><t>",
           help="CPS tags sent before the handshake; empty = none. "
                "3.1 only."),
        _f("i2", "I2 — signature packet (3.1)", section=adv,
           placeholder="<r 48><t>", help="optional; 3.1 only"),
        _f("i3", "I3 — signature packet (3.1)", section=adv,
           help="optional; 3.1 only"),
        _f("i4", "I4 — signature packet (3.1)", section=adv,
           help="optional; 3.1 only"),
        _f("i5", "I5 — signature packet (3.1)", section=adv,
           help="optional; 3.1 only"),
        _f("header_protection_key",
           "HeaderProtectionKey (3.1, blank = keep/auto)", "password",
           section=adv,
           help="base64 32-byte key hiding packet headers; auto-"
                "generated per inbound, delivered in 3.1 configs; "
                "blank keeps the stored key"),
        _f("content_padding_addition",
           "ContentPaddingAddition (3.1)", section=adv,
           placeholder="8-32",
           help="extra random padding per data packet, number or "
                "range up to 64; empty = off. 3.1 only."),
        _f("random_trailers", "RandomTrailers (3.1)", "bool",
           default=False, section=adv,
           help="variable random packet trailers; 3.1 only"),
        _f("disable_cookies", "DisableCookies (3.1)", "bool",
           default=False, section=adv,
           help="never send handshake cookie replies; 3.1 only"),
    ]


def _wireguard_blueprint() -> list[Protocol]:
    return [_proto("amneziawg", "AmneziaWG", 51821, [
        _tr("udp", "UDP", [_none([
            _f("listen", "listen address", placeholder="0.0.0.0", default="0.0.0.0"),
            _f("mtu", "MTU (blank = kernel default)", "int", placeholder="1420"),
            _f("dns", "DNS servers (comma separated)", default="1.1.1.1",
               placeholder="1.1.1.1, 9.9.9.9"),
            _f("address", "tunnel subnet (Address)", default="10.77.77.0/24",
               placeholder="10.77.77.0/24", required=True),
            _f("endpoint", "public endpoint host", placeholder="vpn.example.com",
               help="written into delivered client configs (.conf / QR)"),
            _f("allowed_ips", "peer AllowedIPs default", default="0.0.0.0/0, ::/0",
               help="routed subnets on the client side"),
            _f("persistent_keepalive", "PersistentKeepalive (s)", "int", default=25),
            _f("preshared_keys", "per-peer preshared keys", "bool", default=True,
               help="recommended (post-quantum safety layer)"),
            *_awg_fields(),
            _f("private_key", "server private key (blank = keep current)", "password",
               help="paste a base64 wireguard key ONLY to replace the server key; "
                    "the public key is derived and shown after applying"),
            _f("public_key", "server public key (derived — read only)", "string",
               help="filled automatically; clients authenticate the server with it"),
        ])]),
    ]), _proto("wireguard", "WireGuard", 51820, [
        _tr("udp", "UDP", [_none([
            _f("listen", "listen address", placeholder="0.0.0.0", default="0.0.0.0"),
            _f("mtu", "MTU (blank = kernel default)", "int", placeholder="1420"),
            _f("dns", "DNS servers (comma separated)", default="1.1.1.1",
               placeholder="1.1.1.1, 9.9.9.9"),
            _f("address", "tunnel subnet (Address)", default="10.66.66.0/24",
               placeholder="10.66.66.0/24", required=True),
            _f("endpoint", "public endpoint host", placeholder="vpn.example.com",
               help="written into delivered client configs (.conf / QR)"),
            _f("allowed_ips", "peer AllowedIPs default", default="0.0.0.0/0, ::/0",
               help="routed subnets on the client side"),
            _f("persistent_keepalive", "PersistentKeepalive (s)", "int", default=25),
            _f("preshared_keys", "per-peer preshared keys", "bool", default=True,
               help="recommended (post-quantum safety layer)"),
            _f("private_key", "server private key (blank = keep current)", "password",
               help="paste a base64 wireguard key ONLY to replace the server key; "
                    "the public key is derived and shown after applying"),
            _f("public_key", "server public key (derived — read only)", "string",
               help="filled automatically; clients authenticate the server with it"),
        ])]),
    ])]


def _openvpn_blueprint() -> list[Protocol]:
    return [_proto("ovpn", "OpenVPN", 1194, [
        _tr("udp", "UDP", [_none([
            _f("topology", "topology", "select",
               options=["subnet", "net30", "p2p"], default="subnet"),
            _f("subnet", "tunnel subnet (IPv4 network)", default="10.8.0.0",
               help="each inbound needs its OWN subnet (client routing)"),
            _f("netmask", "tunnel netmask", default="255.255.255.0"),
            _f("cipher", "data cipher", "select",
               options=["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
               default="AES-256-GCM"),
            _f("cipher_fallback", "fallback cipher", "select",
               options=["AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"],
               default="AES-128-GCM"),
            _f("auth", "HMAC auth digest (blank = omit)", "select",
               options=["", "SHA256", "SHA384", "SHA512"], default="",
               help="ignored by AEAD data ciphers; only set for legacy CBC setups"),
            _f("compression", "compression", "select",
               options=["", "lz4-v2", "lzo"], default="",
               help="off is safest (VORACLE); enable only when you know why"),
            _f("dns", "pushed DNS servers (comma separated)",
               default="1.1.1.1, 8.8.8.8"),
            _f("redirect_gateway", "redirect default gateway", "bool", default=True),
            _f("auth_mode", "authentication", "select",
               options=["management", "static"], default="management",
               help="management = per-user panel credentials · static = one shared "
                    "username/password pair"),
            _f("username", "static username (auth=static)"),
            _f("password", "static password (auth=static)", "password"),
            _f("ca_certificate", "CA certificate (PEM, optional)", "file",
               help="bring-your-own PKI: replaces the panel-generated CA"),
            _f("certificate", "server certificate (PEM, optional)", "file",
               help="must match the uploaded private key (validated)"),
            _f("certificate_key", "server private key (PEM, optional)", "file"),
            _f("extra_directives", "extra server.conf directives", "textarea",
               placeholder="max-clients 512\nsndbuf 393216",
               help="advanced, appended verbatim — one directive per line"),
        ])]),
        _tr("tcp", "TCP", [_none([
            _f("topology", "topology", "select",
               options=["subnet", "net30", "p2p"], default="subnet"),
            _f("subnet", "tunnel subnet (IPv4 network)", default="10.9.0.0",
               help="each inbound needs its OWN subnet (client routing)"),
            _f("netmask", "tunnel netmask", default="255.255.255.0"),
            _f("cipher", "data cipher", "select",
               options=["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
               default="AES-256-GCM"),
            _f("cipher_fallback", "fallback cipher", "select",
               options=["AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"],
               default="AES-128-GCM"),
            _f("auth", "HMAC auth digest (blank = omit)", "select",
               options=["", "SHA256", "SHA384", "SHA512"], default=""),
            _f("compression", "compression", "select",
               options=["", "lz4-v2", "lzo"], default=""),
            _f("dns", "pushed DNS servers (comma separated)",
               default="1.1.1.1, 8.8.8.8"),
            _f("redirect_gateway", "redirect default gateway", "bool", default=True),
            _f("auth_mode", "authentication", "select",
               options=["management", "static"], default="management"),
            _f("username", "static username (auth=static)"),
            _f("password", "static password (auth=static)", "password"),
            _f("ca_certificate", "CA certificate (PEM, optional)", "file"),
            _f("certificate", "server certificate (PEM, optional)", "file"),
            _f("certificate_key", "server private key (PEM, optional)", "file"),
            _f("extra_directives", "extra server.conf directives", "textarea",
               placeholder="max-clients 512"),
        ])]),
    ])]


def _ssh_blueprint() -> list[Protocol]:
    return [_proto("ssh", "SSH tunnel", 2022, [
        _tr("tcp", "TCP", [_none([
            _f("authentication", "authentication", "select",
               options=["both", "password", "publickey"], default="both",
               help="never lets you disable BOTH — the panel refuses an sshd "
                    "nobody could log into"),
            _f("password", "default account password (blank = keep)", "password",
               help="used for panel users provisioned without an own password"),
            _f("public_key", "default account public key (blank = keep)", "file",
               help="ssh-ed25519/ssh-rsa/… — installed for every tunnel account "
                    "via a panel-owned AuthorizedKeysFile"),
            _f("shell", "login shell", "select",
               options=["/bin/bash", "/bin/sh", "/bin/zsh", "/usr/sbin/nologin"],
               default="/bin/bash"),
            _f("sftp", "SFTP subsystem", "bool", default=True),
            _f("max_sessions", "max sessions per connection", "int", default=10),
            _f("banner", "login banner text (blank = keep)", "textarea",
               placeholder="Welcome to this server"),
        ])]),
    ])]


def _pptp_blueprint() -> list[Protocol]:
    """Independent ACCEL-PPP provider; never a SoftEther transport."""
    return [_proto(
        "pptp", "PPTP — Legacy / Insecure", 1723,
        [_tr("tcp", "TCP/1723 control + GRE/47 carrier", [_none([
            _f("subnet", "IPv4 client subnet", required=True,
               default="10.77.0.0/24", section="general",
               help="private IPv4 /24 through /29; must not overlap a live route"),
            _f("dns", "IPv4 DNS servers", default="1.1.1.1, 8.8.8.8",
               section="general"),
            _f("authentication", "authentication", "select",
               options=["MS-CHAPv2"], default="MS-CHAPv2", required=True,
               section="general"),
            _f("encryption", "encryption", "select", options=["MPPE128"],
               default="MPPE128", required=True, section="general"),
            _f("network", "network", "select", options=["IPv4"],
               default="IPv4", required=True, section="general"),
            _f("ipv6", "IPv6 (unsupported)", "bool", default=False,
               section="general", help="must remain off"),
            _f("legacy_risk_ack",
               "I accept that PPTP is Legacy / Insecure", "bool",
               default=False, required=True, section="general"),
            _f("internet_exposure_ack",
               "I explicitly allow Internet exposure on TCP/1723 and GRE/47",
               "bool", default=False, required=True, section="general"),
            _f("security_class", "security class", "select",
               options=["legacy_insecure"], default="legacy_insecure",
               required=True, section="general"),
        ])])], fixed_port=True, security_class="legacy_insecure",
        reason=(
            "Legacy/insecure protocol with known MS-CHAPv2 weaknesses. "
            "Use only for clients that cannot use a modern VPN."
        ),
    )]


def _softether_blueprint() -> list[Protocol]:
    """Capabilities of the supported SoftEther **stable** server line.

    Each selectable cell maps to a real vpncmd operation. PPTP is absent here:
    its unsupported SoftEther state remains in the runtime capability matrix,
    while the independent ``pptp`` provider owns its separate wizard. EtherIP is
    absent from the simple wizard because enabling the server bit alone is insufficient:
    every router needs an EtherIpClientAdd identity mapping. It remains an
    Advanced/runtime capability, not a fake one-click inbound.
    """
    # SoftEther recommends at most nine characters for broad built-in L2TP
    # client compatibility. Choice is CSPRNG-backed; ~53 bits from this
    # unambiguous 64-symbol alphabet, visible/copyable/editable in the UI.
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_"
    # f-softpsk-1: the L2TP/IPsec PSK is shared by every L2TP user and sits
    # inside each subscription link — offline guessing once an IKE exchange
    # is captured is the threat model, so 9 random characters is not enough.
    # 24+ alphanumeric (~143 bits) per the installer report's floor.
    psk = "".join(secrets.choice(alphabet) for _ in range(24))
    return [
        _proto("softether", "Native SoftEther VPN", 5555, [
            _tr("tcp", "SoftEther VPN over HTTPS/TCP", [_none()]),
        ]),
        _proto("l2tp", "L2TP/IPsec", 1701, [
            _tr("udp", "UDP 500/4500/1701", [_none([
                _f("ipsec_psk", "IPsec pre-shared key", required=True,
                   default=psk, section="general",
                   help="secure random 24-character default; visible, copyable and editable"),
            ])]),
        ], fixed_port=True),
        _proto("l2tp_raw", "L2TP RAW (no IPsec)", 1701, [
            _tr("udp", "UDP 1701 (unencrypted)", [_none()]),
        ], fixed_port=True),
        _proto("sstp", "Microsoft SSTP compatibility", 443, [
            # SoftEther owns its server certificate. Generic Xray-style PEM
            # upload fields would be a lie here; certificate management is a
            # separate SoftEther server-certificate operation.
            _tr("tcp", "HTTPS/TCP 443", [_none()]),
        ], fixed_port=True),
        _proto("ovpn", "OpenVPN compatibility", 1194, [
            _tr("udp", "UDP", [_none()]),
        ]),
    ]


def _mtproto_blueprint() -> list[Protocol]:
    """MTProto proxy (vendored daemon). One TCP port serves every client
    mode at once — classic DD-plane, secure (RANDOM padding) and fake-TLS
    (secret<hex> / ee… links) are selected by the CLIENT's secret format,
    not by server config — so the wizard has exactly one transport and no
    security cells. Per-user ad tags ride the account, not the inbound."""
    return [_proto(
        "mtproto", "MTProto proxy (Telegram)", 8585,
        [_tr("tcp", "TCP — classic + secure + fake-TLS on the same port", [
            _none([
                _f("mode_classic", "Classic Mode (plain 32-hex secret)", "bool",
                   default=True, section="general",
                   help="serves the raw-secret client handshake"),
                _f("mode_secure", "Secure Mode (dd)", "bool",
                   default=True, section="general",
                   help="padded dd-prefixed secrets — beats DPI that classifies the classic header"),
                _f("mode_faketls", "FakeTLS Mode (ee)", "bool",
                   default=True, section="general",
                   help="secrets masked as TLS ClientHello towards censors"),
                _f("faketls_domain", "FakeTLS Domain", "string",
                   default="www.google.com", section="general",
                   placeholder="www.google.com",
                   help="SNI domain the fake-TLS handshake mimics — must be a real, "
                        "unblocked domain; core-wide (one daemon serves every port)"),
            ]),
        ])],
        reason=None,
    )]


def _telegram_web_blueprint() -> list[Protocol]:
    """Telegram WEB proxy (telemt). The protocol is fixed-port: the
    tg://webproxy link carries no port and clients always dial
    https://<hostname>:443 with a publicly trusted certificate, so the
    one quality knob that matters is the operator's own hostname.
    Carrier/secret-mode are quality knobs; public IP and certificate
    name auto-configure (DNS + panel cert store) and stay advanced."""
    return [_proto(
        "web", "Telegram WEB proxy", 443,
        [_tr("tcp", "HTTPS/WebSocket carrier on fixed port 443", [
            _none([
                _f("hostname", "Public hostname (your domain)", "string",
                   required=True, section="general",
                   placeholder="proxy.example.com",
                   help="domain you control whose A record points to this "
                        "server; the certificate for it must already be "
                        "in the panel (Settings → Domain & SSL). The "
                        "hostname is baked into every customer link — "
                        "changing it invalidates issued links."),
                _f("carrier", "Carrier", "select",
                   options=["https", "https-lanes", "websocket",
                            "websocket-lanes"],
                   default="https", section="general",
                   help="https works everywhere incl. iOS; https-lanes "
                        "is faster on Desktop (HTTP/2); websocket "
                        "variants suit paths where long-polling is "
                        "throttled. Applies core-wide (first inbound)."),
                _f("secret_mode", "Secret mode", "select",
                   options=["dd", "plain"], default="dd",
                   section="general",
                   help="dd = padded secrets (recommended, harder to "
                        "classify); plain = raw 32-hex. ee/FakeTLS is "
                        "not accepted by Telegram WEB."),
                _f("public_ip", "Public IP of the hostname", "string",
                   section="advanced", placeholder="203.0.113.10",
                   help="blank = auto-detect from DNS. Set it only when "
                        "DNS answers differ from the address clients "
                        "actually reach."),
                _f("cert_name", "Certificate name in panel store", "string",
                   section="advanced", placeholder="proxy.example.com",
                   help="blank = same as hostname. Set it when the "
                        "certificate was issued under a different name "
                        "in Certificates."),
            ]),
        ])],
        fixed_port=True,
        reason=None,
    )]

def _mieru_blueprint() -> list[Protocol]:
    """Mieru (upstream mita daemon). One port per inbound; the transport
    choice selects which wires that port serves. Per-user passwords ride
    the account, not the inbound."""
    return [_proto(
        "mieru", "Mieru", 12012,
        [_tr("tcp", "TCP / UDP / TCP+UDP on the same port", [_none([
            _f("transport", "Transport", "select",
               options=["tcp", "udp", "tcp+udp"], default="tcp",
               section="general",
               help="which wires this inbound's port serves"),
        ])])],
        reason=None,
    )]


def _trusttunnel_blueprint() -> list[Protocol]:
    """TrustTunnel (upstream endpoint daemon). One port serves HTTP/1,
    HTTP/2 (TCP) and QUIC (UDP) at once; TLS is mandatory — the panel
    mints a self-signed cert per inbound and pins it in tt:// links."""
    return [_proto(
        "trusttunnel", "TrustTunnel", 443,
        [_tr("tcp", "HTTP/1 + HTTP/2 (TCP) and QUIC (UDP) on the same port",
             [_none([
                 _f("hostname", "TLS hostname (DNS name)", "string",
                    default="", section="general",
                    placeholder="vpn.example.com",
                    help="SNI / certificate name; blank = the core's "
                         "advertise host, else localhost. An IP literal "
                         "cannot be a TLS SNI and is refused."),
             ])])],
        reason=None,
    )]


def _webproxy_blueprint() -> list[Protocol]:
    """Web Proxy (upstream GOST v3). One inbound = a per-user port range
    on one base port: every provisioned user gets the next free port of
    the range, served by the protocols selected here (both ride the
    same port via GOST's auto-detection when both are picked). Per-user
    credentials ride the account, not the inbound."""

    def fields() -> list[Field]:
        return [
            _f("protocols", "Served protocols", "multiselect",
               options=["http", "socks5"], default=["http", "socks5"],
               section="general",
               help="protocols each user's port answers; both = one port "
                    "auto-detects HTTP and SOCKS5"),
            _f("port_count", "Port range size (users per inbound)", "int",
               default=100, section="general",
               help="the inbound's base port plus this many consecutive "
                    "ports are reserved, one per user"),
        ]

    return [
        _proto(
            "http", "HTTP proxy (Web Proxy)", 8080,
            [_tr("tcp", "TCP — per-user ports with quota accounting",
                 [_none(fields())])],
            reason=None,
        ),
        _proto(
            "socks5", "SOCKS5 proxy (Web Proxy)", 1080,
            [_tr("tcp", "TCP — per-user ports with quota accounting",
                 [_none(fields())])],
            reason=None,
        ),
    ]


def _veilway_blueprint() -> list[Protocol]:
    """Veilway (upstream node daemon, alpha). One inbound = one
    transport; the transport cards are the chips. Only quality knobs
    are asked — keys, secrets, pools, paths, cookies, peer isolation
    and the decoy are minted automatically by the driver. Advanced
    (collapsed) carries the web-server facts ws/fronted need."""

    def fields(proto: str) -> list[Field]:
        out = [
            _f("mtu", "MTU", "int", required=True,
               default=1320 if proto == "udp-obfs" else 1390,
               section="general",
               help="tunnel MTU; 1320 leaves headroom for the "
                    "udp-obfs envelope on lossy paths (gaming)"),
            _f("dns", "DNS resolver", required=True, default="1.1.1.1",
               section="general",
               help="upstream resolver for this inbound's users"),
            _f("padding_profile", "Padding profile", "select",
               required=True,
               options=["gaming-minimal", "stealth"],
               default="gaming-minimal" if proto == "udp-obfs"
                       else "stealth",
               section="general",
               help="gaming-minimal = smallest padding upstream "
                    "allows + tightest keepalive (least added size); "
                    "stealth = upstream default padding ranges"),
        ]
        if proto in ("ws", "tls", "fronted"):
            out.append(_f(
                "host", "Public host (your web server)", section="advanced",
                placeholder="vpn.example.com",
                help="ws/fronted sit behind your own web server, "
                     "which ends TLS and hands this path to the node "
                     "on loopback — the profile points here. For tls "
                     "it names the self-signed certificate."))
        if proto in ("ws", "fronted"):
            out.append(_f(
                "public_port", "Public port (web server)", "int",
                default=443, section="advanced",
                help="port clients dial on your web server; the "
                     "inbound port above is the loopback listener "
                     "behind it"))
        if proto in ("ws", "tls", "fronted"):
            out += [
                _f("path", "Transport path", section="advanced",
                   placeholder="blank = random path, minted for you",
                   help="at least 12 characters; blank keeps the "
                        "auto-generated path"),
                _f("decoy_origin", "Decoy origin (your site)",
                   section="advanced",
                   placeholder="http://127.0.0.1:8080",
                   help="strangers are relayed here; blank uses the "
                        "built-in plain page"),
            ]
        out += [
            _f("keepalive_lo", "Keepalive from (s, 0 = profile)",
               "int", default=0, section="advanced",
               help="idle keepalive range in the profile; "
                    "gaming-minimal is 10-20s, stealth 20-40s"),
            _f("keepalive_hi", "Keepalive to (s, 0 = profile)",
               "int", default=0, section="advanced"),
        ]
        return out

    return [
        _proto("udp-obfs", "udp-obfs (gaming)", 443,
               [_tr("udp", "UDP, obfuscated envelope",
                    [_none(fields("udp-obfs"))])], reason=None),
        _proto("ws", "ws (behind web server)", 8443,
               [_tr("tcp", "WebSocket via your web server",
                    [_none(fields("ws"))])], reason=None),
        _proto("tls", "tls (node ends TLS)", 8443,
               [_tr("tcp", "TLS + WebSocket, self-signed pin",
                    [_none(fields("tls"))])], reason=None),
        _proto("fronted", "fronted (CDN polling)", 8443,
               [_tr("tcp", "HTTP polling via your web server / CDN",
                    [_none(fields("fronted"))])], reason=None),
    ]


def _hysteria2_apernet_blueprint() -> list[Protocol]:
    """Hysteria2 (apernet) standalone core. Quality knobs only: port,
    obfs on/off (+ auto password), SNI/cert mode, optional bandwidth
    caps; masquerade + custom cert paths are advanced-collapsed.
    Distinct from sing-box's built-in Hysteria2 protocol — this core
    authenticates users from the panel and kicks live sessions
    natively, so suspend never restarts anyone else."""
    return [_proto(
        "hysteria2", "Hysteria 2 (apernet standalone)", 443,
        [_tr("quic", "QUIC (UDP) — official apernet daemon", [_none([
            _f("sni", "SNI / certificate name", section="general",
               default="www.bing.com", placeholder="www.bing.com",
               help="the TLS name clients dial; with the self-signed "
                    "mode the panel mints a certificate for exactly "
                    "this name and links carry insecure=1"),
            _f("obfs_mode", "Obfuscation (salamander)", "select",
               options=["salamander", "none"], default="salamander",
               section="general",
               help="salamander wraps every QUIC packet so the wire "
                    "does not look like HTTP/3; recommended on"),
            _f("obfs", "obfs password (blank = auto / keep)", "password",
               section="general",
               depends_on={"obfs_mode": ["salamander"]},
               help="minted automatically and kept across edits when "
                    "left blank; delivered inside hy2:// links"),
            _f("cert_mode", "Certificate", "select",
               options=["self-signed", "custom"], default="self-signed",
               section="general",
               help="self-signed = panel-minted, works immediately; "
                    "custom = your real certificate files on this "
                    "server (paths in Advanced), links then verify "
                    "properly with no insecure flag"),
            _f("up_mbps", "up cap (Mbps, 0 = unlimited)", "int",
               default=0, section="general",
               help="leave 0 for gaming — caps weaken Hysteria's "
                    "loss compensation on unstable lines"),
            _f("down_mbps", "down cap (Mbps, 0 = unlimited)", "int",
               default=0, section="general"),
            _f("masquerade", "masquerade URL", section="advanced",
               default="https://www.bing.com",
               placeholder="https://www.bing.com",
               help="non-Hysteria traffic is answered like this "
                    "site; blank disables the face"),
            _f("certificate_path", "certificate file path (on this server)",
               section="advanced",
               depends_on={"cert_mode": ["custom"]},
               placeholder="/etc/letsencrypt/live/example.com/fullchain.pem"),
            _f("certificate_key_path", "private key file path (on this server)",
               section="advanced",
               depends_on={"cert_mode": ["custom"]},
               placeholder="/etc/letsencrypt/live/example.com/privkey.pem"),
        ])])],
        reason=None,
    )]


def _openconnect_blueprint() -> list[Protocol]:
    """OpenConnect (ocserv). One TLS/DTLS listener per process; the driver
    owns the server certificate (panel CA / configured paths), so there are
    deliberately NO certificate-upload fields here — the driver's inbound
    contract rejects certificate keys outright. Per-user username/password
    accounts ride the account, not the inbound."""
    return [_proto("openconnect", "OpenConnect", 443, [
        _tr("tls", "TLS/DTLS", [_sec("tls", "TLS", [
            _f("subnet", "client subnet (IPv4 network)", required=True,
               default="10.80.0.0/24", section="general",
               help="private IPv4 pool clients are addressed from"),
            _f("dns", "DNS servers (comma separated)",
               default="1.1.1.1, 8.8.8.8", section="general",
               help="pushed to clients (first two are used)"),
            _f("full_tunnel", "full tunnel (route all client traffic)",
               "bool", default=True, section="general",
               help="off = split tunnel (only the client subnet is routed)"),
            _f("max_same_clients", "max simultaneous sessions per user",
               "int", default=1, section="advanced",
               help="0 = unlimited"),
        ])]),
    ])]


def _strongswan_blueprint() -> list[Protocol]:
    """IPsec family (strongSwan): IKEv2 road-warrior users + GRE
    site-to-site tunnels on one charon. IKEv2 ports/auth are fixed by the
    protocol (UDP/500 + NAT-T 4500, EAP-MSCHAPv2; server certificate is
    panel-managed). GRE has no port at all (IP protocol 47) — the wizard's
    fixed 47 is the protocol number, and the driver accepts-and-ignores
    the listen/port pair the spec always carries."""
    return [
        _proto("ikev2", "IKEv2", 500, [
            _tr("udp", "UDP 500/4500 (NAT-T)", [_none([
                _f("subnet", "virtual-IP subnet (IPv4 network)",
                   required=True, default="10.78.0.0/24", section="general",
                   help="private IPv4 pool clients are addressed from"),
                _f("dns", "DNS servers (comma separated)",
                   default="1.1.1.1, 8.8.8.8", section="general",
                   help="pushed to clients (first two are used)"),
                _f("nat_port", "NAT-T port (fixed)", "int", default=4500,
                   section="advanced",
                   help="IKEv2 NAT traversal is fixed to UDP/4500"),
                _f("authentication", "user authentication", "select",
                   options=["EAP-MSCHAPv2"], default="EAP-MSCHAPv2",
                   section="advanced",
                   help="per-user username/password; the server "
                        "authenticates with its certificate"),
            ])]),
        ], fixed_port=True),
        _proto("gre", "GRE (site-to-site)", 47, [
            _tr("gre", "GRE (IP protocol 47, no port)", [_none([
                _f("local", "local endpoint (this server's public IPv4)",
                   required=True, section="general",
                   placeholder="203.0.113.10"),
                _f("remote", "remote endpoint (peer public IPv4)",
                   required=True, section="general",
                   placeholder="198.51.100.20",
                   help="tunnels are demultiplexed by remote endpoint — "
                        "each peer gets one GRE inbound"),
                _f("tunnel_local", "tunnel address here (IPv4/prefix)",
                   required=True, section="general",
                   placeholder="10.99.0.1/30"),
                _f("tunnel_remote", "tunnel address on the peer (IPv4/prefix)",
                   required=True, section="general",
                   placeholder="10.99.0.2/30",
                   help="prefix must match the local tunnel address"),
                _f("mtu", "MTU", "int", default=1400, section="advanced"),
                _f("ipsec_protect", "protect with IPsec (transport mode)",
                   "bool", default=False, section="advanced",
                   help="encrypts the GRE carrier with a pre-shared key"),
                _f("ipsec_psk", "IPsec pre-shared key", "password",
                   section="advanced",
                   help="required (min. 8 characters) when IPsec "
                        "protection is on; must match the peer"),
            ])]),
        ], fixed_port=True),
    ]


# --------------------------------------------------------------------- #
# registry — keyed by the CORES' canonical ids (their `metadata.id`),
# with accepted aliases. Field-reported bug: this used
# to key the sing-box blueprint on "singbox" while the real core id (and
# the dashboard URL) is "sing-box" — every wizard-schema fetch for the
# panel's primary core 404'd with "the wizard blueprint could not be
# loaded". Ids now resolve through one canonical map.
# --------------------------------------------------------------------- #

_BLUEPRINTS = {
    "xray": _xray_blueprint,
    "sing-box": _singbox_blueprint,
    "wireguard": _wireguard_blueprint,
    "openvpn": _openvpn_blueprint,
    "ssh": _ssh_blueprint,
    "softether": _softether_blueprint,
    "pptp": _pptp_blueprint,
    "mtproto": _mtproto_blueprint,
    "telegram-web": _telegram_web_blueprint,
    "mieru": _mieru_blueprint,
    "trusttunnel": _trusttunnel_blueprint,
    "webproxy": _webproxy_blueprint,
    "veilway": _veilway_blueprint,
    "hysteria2-apernet": _hysteria2_apernet_blueprint,
    "openconnect": _openconnect_blueprint,
    "strongswan": _strongswan_blueprint,
}

_ALIASES = {
    "singbox": "sing-box",
}


def wizard_supported(core_id: str) -> bool:
    """True when an inbound-wizard blueprint exists for this core id."""
    cid = _ALIASES.get(core_id.lower(), core_id.lower())
    return cid in _BLUEPRINTS


def blueprint_for(core_id: str) -> dict[str, Any]:
    """The wizard blueprint for one core, built dynamically per call
    (never a cached static blob); KeyError on a genuinely wizardless engine.
    The returned ``core_id`` is always the canonical id."""
    cid = _ALIASES.get(core_id.lower(), core_id.lower())
    builder = _BLUEPRINTS.get(cid)
    if builder is None:
        raise KeyError(core_id)
    protocols = builder()
    # transport field libraries ride along every security of that transport
    for p in protocols:
        for t in p["transports"]:
            extra = _TRANSPORT_FIELDS.get(t["id"])
            if not extra:
                continue
            for s in t["securities"]:
                keys = {f["key"] for f in s["fields"]}
                merged = [f for f in extra if f["key"] not in keys]
                s["fields"] = [*merged, *s["fields"]]
    return {"core_id": cid, "protocols": protocols}


# transport/security specific field attachments (applied at merge time)
_TRANSPORT_FIELDS: dict[str, list[Field]] = {
    "ws": WS_FIELDS,
    "httpupgrade": HUP_FIELDS,
    "grpc": GRPC_FIELDS,
    "xhttp": XHTTP_FIELDS,
    "http": H2_FIELDS,
    "h2": H2_FIELDS,
}
