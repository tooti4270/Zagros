"""Pure helpers around the `wg` wireguard-tools command line.

Everything here is deterministic text↔model logic with **no IO**, so it is
exhaustively unit-testable with captured fixtures:

  * :func:`parse_wg_dump` — `wg show all dump` output → structured peers
    (this is the ONLY realistic source of per-peer rx/tx/handshake data).
  * :func:`strip_config`  — equivalent of `wg-quick strip`: reduce a full
    interface config to the subset `wg syncconf` accepts (live apply).
  * :func:`render_interface` / :func:`render_client` — INI renderers.
  * key validation + free-IP allocation helpers.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
from dataclasses import dataclass, field

from app.cores.exceptions import CoreError

_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")


def is_valid_key(value: str) -> bool:
    """WireGuard keys are 32-byte Curve25519 values, base64-encoded (44 chars)."""
    return bool(_KEY_RE.match(value))


# ---------------------------------------------------------------------- #
# AmneziaWG obfuscation parameters (1.0 set + 3.1 additions)             #
# ---------------------------------------------------------------------- #
#: Protocol generations the panel can install (the operator's version picker).
#: The choice is CORE-level (``awg_version`` setting): one tooling set
#: serves every AmneziaWG inbound of the core, exactly like Nova server.
#: Per-inbound parameters for BOTH generations are stored on the
#: listener at all times; only the installed generation's set is
#: rendered into server/client configs, so switching back to 1.0
#: reproduces the exact pre-switch 1.0 configs (keys, H1-H4, S1/S2
#: untouched) and 3.1 values stay dormant until 3.1 is installed again.
AWG_VERSIONS: tuple[str, ...] = ("1.0", "3.1")
AWG_DEFAULT_VERSION = "1.0"


def normalize_awg_version(value: object) -> str:
    """Canonical picker value; unknown values fail closed."""
    text = str(value or AWG_DEFAULT_VERSION).strip().lower()
    text = text.removeprefix("awg-").removeprefix("v")
    if text in ("1", "1.0"):
        return "1.0"
    if text in ("3", "3.1"):
        return "3.1"
    raise CoreError(
        f"amneziawg version must be one of {', '.join(AWG_VERSIONS)} "
        f"(got {value!r})")


#: Listener-dict / settings keys carrying the AWG 1.0 parameters.
AWG_KEYS: tuple[str, ...] = (
    "awg_jc", "awg_jmin", "awg_jmax", "awg_s1", "awg_s2",
    "awg_h1", "awg_h2", "awg_h3", "awg_h4",
)
#: Additional keys only AmneziaWG 3.1 understands (stored dormant on 1.0).
AWG31_KEYS: tuple[str, ...] = (
    "awg_s3", "awg_s4",
    "awg_i1", "awg_i2", "awg_i3", "awg_i4", "awg_i5",
    "awg_header_protection_key", "awg_content_padding_addition",
    "awg_random_trailers", "awg_disable_cookies",
)
AWG_ALL_KEYS: tuple[str, ...] = AWG_KEYS + AWG31_KEYS
#: INI key for each parameter, as written by awg / awg-quick configs.
AWG_INI_KEYS: dict[str, str] = {
    "awg_jc": "Jc", "awg_jmin": "Jmin", "awg_jmax": "Jmax",
    "awg_s1": "S1", "awg_s2": "S2", "awg_s3": "S3", "awg_s4": "S4",
    "awg_h1": "H1", "awg_h2": "H2", "awg_h3": "H3", "awg_h4": "H4",
    "awg_i1": "I1", "awg_i2": "I2", "awg_i3": "I3",
    "awg_i4": "I4", "awg_i5": "I5",
    "awg_header_protection_key": "HeaderProtectionKey",
    "awg_content_padding_addition": "ContentPaddingAddition",
    "awg_random_trailers": "RandomTrailers",
    "awg_disable_cookies": "DisableCookies",
}
#: Defaults for the operator-editable parameters (upstream-recommended).
#: S3/S4 default to 15 so header protection (which needs every S >= 12,
#: the ChaCha20 nonce is the first 12 prefix bytes) works out of the box.
AWG_DEFAULTS: dict[str, int] = {
    "awg_jc": 4, "awg_jmin": 8, "awg_jmax": 80,
    "awg_s1": 15, "awg_s2": 15, "awg_s3": 15, "awg_s4": 15,
}
#: Default signature packet (3.1): one random pre-handshake datagram.
#: An explicitly stored empty string means the operator cleared it.
AWG_DEFAULT_I1 = "<r 64>"
_H_MIN, _H_MAX = 5, 2_147_483_647
#: Header protection needs S1..S4 >= 12 (amneziawg-go UAPI enforces it).
AWG_HPK_MIN_S = 12

#: Quality presets — the ONLY everyday knob in the inbound form.
#: ``gaming`` keeps junk/padding small (latency first); ``stealth``
#: trades bytes for a less recognisable flow. H1-H4 and the header
#: protection key are identity material and are never preset-owned.
AWG_PRESETS: dict[str, dict] = {
    "gaming": {
        "awg_jc": 3, "awg_jmin": 8, "awg_jmax": 40,
        "awg_s1": 15, "awg_s2": 15, "awg_s3": 15, "awg_s4": 12,
        "awg_i1": "<r 64>", "awg_i2": "", "awg_i3": "",
        "awg_i4": "", "awg_i5": "",
        "awg_content_padding_addition": "",
        "awg_random_trailers": False, "awg_disable_cookies": False,
    },
    "stealth": {
        "awg_jc": 6, "awg_jmin": 16, "awg_jmax": 96,
        "awg_s1": 32, "awg_s2": 32, "awg_s3": 32, "awg_s4": 16,
        "awg_i1": "<r 96>", "awg_i2": "<r 48><t>", "awg_i3": "",
        "awg_i4": "", "awg_i5": "",
        "awg_content_padding_addition": "8-32",
        "awg_random_trailers": True, "awg_disable_cookies": False,
    },
}
AWG_PRESET_NAMES: tuple[str, ...] = ("gaming", "stealth", "custom")


def mint_awg_headers() -> tuple[int, int, int, int]:
    """Four unique random magic-header values (H1–H4) in the valid range."""
    values: set[int] = set()
    while len(values) < 4:
        values.add(secrets.randbelow(_H_MAX - _H_MIN + 1) + _H_MIN)
    return tuple(sorted(values))  # type: ignore[return-value]


def mint_header_protection_key() -> str:
    """base64(32 random bytes) — the 3.1 HeaderProtectionKey shape."""
    import base64

    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


_CPS_TAG_RE = re.compile(
    r"<(?:b 0x[0-9a-fA-F]+|r \d+|rc \d+|rd \d+|t|c|wt \d+)>")
_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def _validate_cps(name: str, value: str) -> None:
    """Signature packets are CPS tag strings: <b 0x..><r N><rc N><rd N><t>.

    Anything else (newlines above all — this lands in an INI file that
    wg-quick parses as root) is refused, never rendered."""
    if not value:
        return
    rest = _CPS_TAG_RE.sub("", value)
    if rest:
        raise CoreError(
            f"amneziawg {name} must be a CPS tag string like "
            f"'<b 0xc000000001><r 64><t>' (got {value!r})")
    total = 0
    for tag in _CPS_TAG_RE.findall(value):
        body = tag[1:-1]
        if body.startswith("b "):
            total += (len(body) - 4) // 2
        elif body[0] in "r" and body.split()[-1].isdigit():
            total += int(body.split()[-1])
        elif body == "t":
            total += 4
    if total > 1280:
        raise CoreError(
            f"amneziawg {name} signature packet is {total} bytes; "
            "keep it under 1280 so it never fragments")


def _validate_range(name: str, value: str, *, maximum: int) -> None:
    if not value:
        return
    match = _RANGE_RE.match(value)
    if not match:
        raise CoreError(
            f"amneziawg {name} must be a number or range like '8-32' "
            f"(got {value!r})")
    lo = int(match.group(1))
    hi = int(match.group(2) or lo)
    if lo > hi or hi > maximum:
        raise CoreError(
            f"amneziawg {name} range must satisfy 0 <= min <= max "
            f"<= {maximum} (got {value!r})")


@dataclass(frozen=True, slots=True)
class AwgParams:
    """The AmneziaWG obfuscation set of ONE inbound (both generations).

    The parameters are per-inbound: S1–S4, H1–H4, I1–I5 and the header
    protection key must be IDENTICAL on the server interface and every
    client config of that inbound; Jc/Jmin/Jmax may differ per side,
    but the panel renders the same values on both so a delivered
    config always matches its server.

    ``version`` is the INSTALLED generation (core-level picker): it
    decides which subset :meth:`ini_lines` renders. The stored values
    of the other generation are preserved untouched, which is what
    makes the 1.0 <-> 3.1 switch exactly reversible.
    """

    jc: int = 4
    jmin: int = 8
    jmax: int = 80
    s1: int = 15
    s2: int = 15
    h1: int = 0
    h2: int = 0
    h3: int = 0
    h4: int = 0
    # --- 3.1 additions (dormant while 1.0 is installed) ---
    s3: int = 15
    s4: int = 15
    i1: str = AWG_DEFAULT_I1
    i2: str = ""
    i3: str = ""
    i4: str = ""
    i5: str = ""
    header_protection_key: str = ""
    content_padding_addition: str = ""
    random_trailers: bool = False
    disable_cookies: bool = False
    version: str = AWG_DEFAULT_VERSION

    @property
    def header_protection_active(self) -> bool:
        """HPK renders only in 3.1 with every S >= 12 (UAPI rule).

        An inbound whose S1/S2 were tuned below 12 for 1.0 (e.g. a
        lite gaming profile) keeps those exact values in 3.1 and
        simply runs without header protection until the operator
        raises S1/S2 — nothing is silently rewritten."""
        return (
            self.version == "3.1"
            and bool(self.header_protection_key)
            and min(self.s1, self.s2, self.s3, self.s4) >= AWG_HPK_MIN_S
        )

    @classmethod
    def from_mapping(cls, mapping: dict | None,
                     version: object = AWG_DEFAULT_VERSION) -> "AwgParams":
        """Build from a listener/settings mapping (``awg_*`` keys).

        Missing H values (or 0) and a missing header protection key
        are minted once here; the caller persists the resulting
        mapping (see :meth:`to_mapping`) so the values stay stable
        across restarts and version switches.
        """
        mapping = mapping or {}
        values: dict = {"version": normalize_awg_version(version)}
        for key in AWG_KEYS + ("awg_s3", "awg_s4"):
            raw = mapping.get(key)
            field_name = key.removeprefix("awg_")
            if raw in (None, ""):
                values[field_name] = AWG_DEFAULTS.get(key, 0)
            else:
                values[field_name] = int(raw)
        for name in ("i1", "i2", "i3", "i4", "i5"):
            raw = mapping.get(f"awg_{name}")
            if raw is None:
                values[name] = AWG_DEFAULT_I1 if name == "i1" else ""
            else:
                values[name] = str(raw).strip()
        raw_hpk = mapping.get("awg_header_protection_key")
        values["header_protection_key"] = (
            str(raw_hpk).strip() if raw_hpk else mint_header_protection_key())
        values["content_padding_addition"] = str(
            mapping.get("awg_content_padding_addition") or "").strip()
        for name in ("random_trailers", "disable_cookies"):
            raw = mapping.get(f"awg_{name}")
            values[name] = raw is True or str(raw).lower() in (
                "true", "on", "1", "yes")
        if not all(values[name] for name in ("h1", "h2", "h3", "h4")):
            minted = mint_awg_headers()
            for name, value in zip(("h1", "h2", "h3", "h4"), minted):
                if not values[name]:
                    values[name] = value
            # a partially-supplied header set may collide with a minted one
            if len({values[n] for n in ("h1", "h2", "h3", "h4")}) < 4:
                values.update(dict(zip(("h1", "h2", "h3", "h4"), mint_awg_headers())))
        params = cls(**values)
        params.validate()
        return params

    def to_mapping(self) -> dict:
        """Every stored key (both generations) for listener persistence."""
        return {key: getattr(self, key.removeprefix("awg_"))
                for key in AWG_ALL_KEYS}

    def validate(self) -> None:
        """Range/constraint checks from the AmneziaWG spec (both sets)."""
        if not 0 <= self.jc <= 128:
            raise CoreError(f"amneziawg Jc out of range (0..128): {self.jc}")
        if not 0 <= self.jmin < self.jmax <= 1280:
            raise CoreError(
                f"amneziawg junk sizes must satisfy 0 <= Jmin < Jmax <= 1280 "
                f"(got Jmin={self.jmin}, Jmax={self.jmax})"
            )
        if not 0 <= self.s1 <= 1132:
            raise CoreError(f"amneziawg S1 out of range (0..1132): {self.s1}")
        if not 0 <= self.s2 <= 1188:
            raise CoreError(f"amneziawg S2 out of range (0..1188): {self.s2}")
        if self.s1 and self.s2 and self.s1 + 56 == self.s2:
            raise CoreError("amneziawg S1 + 56 must differ from S2")
        if not 0 <= self.s3 <= 1216:
            raise CoreError(f"amneziawg S3 out of range (0..1216): {self.s3}")
        if not 0 <= self.s4 <= 32:
            raise CoreError(
                f"amneziawg S4 out of range (0..32): {self.s4} — S4 pads "
                "EVERY data packet, larger values eat the tunnel MTU")
        headers = (self.h1, self.h2, self.h3, self.h4)
        for value in headers:
            if not _H_MIN <= value <= _H_MAX:
                raise CoreError(
                    f"amneziawg magic headers H1-H4 must be in "
                    f"{_H_MIN}..{_H_MAX} (got {value})"
                )
        if len(set(headers)) != 4:
            raise CoreError("amneziawg magic headers H1-H4 must be unique")
        for name in ("i1", "i2", "i3", "i4", "i5"):
            _validate_cps(name.upper(), getattr(self, name))
        if self.header_protection_key and not is_valid_key(
                self.header_protection_key):
            raise CoreError(
                "amneziawg HeaderProtectionKey must be a base64 32-byte "
                "key (44 chars, like a WireGuard key)")
        _validate_range("ContentPaddingAddition",
                        self.content_padding_addition, maximum=64)

    def ini_lines(self) -> list[str]:
        """The [Interface] lines for the INSTALLED generation.

        1.0 renders exactly the historic nine lines (byte-identical
        configs for existing clients). 3.1 adds S3/S4, the configured
        I1–I5 signature packets, and — when active — the header
        protection key plus the optional padding/trailer knobs.
        """
        lines = [
            f"Jc = {self.jc}", f"Jmin = {self.jmin}",
            f"Jmax = {self.jmax}", f"S1 = {self.s1}", f"S2 = {self.s2}",
        ]
        if self.version == "3.1":
            lines += [f"S3 = {self.s3}", f"S4 = {self.s4}"]
        lines += [
            f"H1 = {self.h1}", f"H2 = {self.h2}",
            f"H3 = {self.h3}", f"H4 = {self.h4}",
        ]
        if self.version == "3.1":
            for name in ("i1", "i2", "i3", "i4", "i5"):
                value = getattr(self, name)
                if value:
                    lines.append(f"{name.upper()} = {value}")
            if self.header_protection_active:
                lines.append(
                    f"HeaderProtectionKey = {self.header_protection_key}")
            if self.content_padding_addition:
                lines.append(
                    "ContentPaddingAddition = "
                    f"{self.content_padding_addition}")
            if self.random_trailers:
                lines.append("RandomTrailers = on")
            if self.disable_cookies:
                lines.append("DisableCookies = on")
        return lines


_UNSAFE_COMMENT_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _safe_comment(value: str) -> str:
    """Flatten a peer comment to a single inert INI comment line.

    The comment (an account id) is rendered immediately before the
    ``[Peer]`` header, i.e. it lands in the preceding ``[Interface]``
    section, where wg-quick executes keys such as ``PostUp`` as root.
    A CR/LF in the value would smuggle whole config lines into that
    section (bug hunt §3 C3), so every control character is collapsed
    to a space — the comment stays one line and can never become a key.
    """
    return _UNSAFE_COMMENT_CHARS_RE.sub(" ", str(value))


@dataclass(frozen=True, slots=True)
class PeerStat:
    interface: str
    public_key: str
    preshared_key: str | None
    endpoint: str | None              # "host:port" as reported by wg (or None)
    allowed_ips: tuple[str, ...]
    latest_handshake: int             # unix seconds; 0 = never
    transfer_rx: int                  # bytes client→server (server received)
    transfer_tx: int                  # bytes server→client (server sent)
    persistent_keepalive: int


@dataclass(frozen=True, slots=True)
class WireGuardDump:
    interfaces: tuple[str, ...]
    peers: tuple[PeerStat, ...]
    listen_ports: dict[str, int] = field(default_factory=dict)


def parse_wg_dump(text: str) -> WireGuardDump:
    """Parse `wg show all dump` (machine-readable, tab-separated).

    Interface line: if\\tpriv\\tpub\\tlisten\\tfwmark
    Peer line:      if\\tpub\\tpsk\\tendpoint\\tallowed\\thandshake\\trx\\ttx\\tkeepalive
    """
    interfaces: dict[str, int] = {}
    seen_order: list[str] = []
    peers: list[PeerStat] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        cols = line.split("\t")
        # Interface line: wg emits exactly 5 columns; AmneziaWG's `awg`
        # emits the same head (if\tpriv\tpub\tlisten) followed by the
        # Jc/Jmin/Jmax/S1/S2/H1-H4 obfuscation fields, so the row is much
        # wider. Discriminate structurally instead of by width: an
        # interface row's 4th column is the numeric listen port and its
        # 5th is fwmark (wg) or Jc (awg) — never an AllowedIPs value,
        # which is what a peer row carries in that position.
        if (len(cols) >= 5 and cols[3].isdigit()
                and "/" not in cols[4] and cols[4] != "(none)"):
            name, _priv, _pub, listen = cols[0], cols[1], cols[2], cols[3]
            interfaces[name] = int(listen)
            seen_order.append(name)
        elif len(cols) >= 9:  # peer (allowed-ips may contain no tabs; safe)
            (name, pubkey, psk, endpoint, allowed,
             handshake, rx, tx, keepalive) = cols[:9]
            peers.append(PeerStat(
                interface=name,
                public_key=pubkey,
                preshared_key=None if psk == "(none)" else psk,
                endpoint=None if endpoint == "(none)" else endpoint,
                allowed_ips=tuple(a.strip() for a in allowed.split(",") if a.strip()),
                latest_handshake=int(handshake),
                transfer_rx=int(rx),
                transfer_tx=int(tx),
                persistent_keepalive=(0 if keepalive in ("off", "(none)")
                                      else int(keepalive)),
            ))
        else:  # pragma: no cover - defensive: unknown row from newer wg
            continue
    return WireGuardDump(
        interfaces=tuple(seen_order),
        peers=tuple(peers),
        listen_ports=interfaces,
    )


# ---------------------------------------------------------------------- #
# config rendering + stripping                                           #
# ---------------------------------------------------------------------- #

@dataclass(frozen=True, slots=True)
class DesiredPeer:
    """Panel-desired state of one peer (what MUST exist in the interface)."""

    comment: str                      # account id (rendered as INI comment)
    public_key: str
    allowed_ips: tuple[str, ...]
    preshared_key: str | None = None


# Standard forwarding/NAT hook block. IPv4 forwarding is deliberately NOT a
# PostUp sysctl: Docker host-network containers mount /proc/sys read-only, so
# changing it after interface creation fails and leaves a half-started tunnel.
# LocalWireGuardBackend preflights forwarding before wg-quick; the installer
# enables and persists it on the host. PostUp/PostDown own firewall state only:
#   * FORWARD accepts for the tunnel interface, `-C || -A` = idempotent
#     even across an unclean flap (no duplicated rules ever);
#   * MASQUERADE is scoped to this tunnel's source subnet and the default-route
#     interface discovered at runtime (no fake eth0; no cross-core rule theft);
#   * PostDown removes exactly the rules PostUp added (`|| true` keeps a
#     partially-applied prior state from breaking teardown).
# `wg syncconf` never sees these lines (strip drops every Post* key), so
# live peer updates stay non-disruptive.
_FORWARD_NAT_HOOKS: tuple[str, ...] = (
    "PostUp = iptables -C FORWARD -i %i -j ACCEPT 2>/dev/null || "
    "iptables -A FORWARD -i %i -j ACCEPT",
    "PostUp = iptables -C FORWARD -o %i -j ACCEPT 2>/dev/null || "
    "iptables -A FORWARD -o %i -j ACCEPT",
    'PostUp = IF=$(ip route show default 2>/dev/null | '
    "awk '/^default/ {print $5; exit}'); if [ -n \"$IF\" ]; then "
    'iptables -t nat -C POSTROUTING -s {source} -o "$IF" -j MASQUERADE 2>/dev/null || '
    'iptables -t nat -A POSTROUTING -s {source} -o "$IF" -j MASQUERADE; fi',
    "PostDown = iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null || true",
    "PostDown = iptables -D FORWARD -o %i -j ACCEPT 2>/dev/null || true",
    'PostDown = IF=$(ip route show default 2>/dev/null | '
    "awk '/^default/ {print $5; exit}'); if [ -n \"$IF\" ]; then "
    'iptables -t nat -D POSTROUTING -s {source} -o "$IF" -j MASQUERADE 2>/dev/null || true; fi',
)


def render_interface(
    *,
    private_key: str,
    address: str,
    listen_port: int,
    peers: list[DesiredPeer],
    dns: list[str] | None = None,
    table_off: bool = True,
    forward_nat: bool = False,
    mtu: int | None = None,
    awg: AwgParams | None = None,
) -> str:
    """Full wg-quick compatible interface file.

    ``forward_nat=True`` appends the PostUp/PostDown forwarding+MASQUERADE
    hook block (item 12) — required for the panel's default full-tunnel
    client configs to actually carry traffic.
    """
    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {address}",
        f"ListenPort = {listen_port}",
    ]
    if mtu:
        lines.append(f"MTU = {int(mtu)}")
    if awg is not None:
        lines += awg.ini_lines()
    if table_off:
        lines.append("Table = off")
    if forward_nat:
        source = str(ipaddress.ip_interface(address).network)
        lines += [hook.replace("{source}", source) for hook in _FORWARD_NAT_HOOKS]
    for peer in peers:
        lines += [
            "",
            f"# {_safe_comment(peer.comment)}",
            "[Peer]",
            f"PublicKey = {peer.public_key}",
        ]
        if peer.preshared_key:
            lines.append(f"PresharedKey = {peer.preshared_key}")
        lines.append(f"AllowedIPs = {', '.join(peer.allowed_ips)}")
    return "\n".join(lines) + "\n"


_STRIPPED_IFACE_KEYS = {
    "privatekey", "listenport", "fwmark",
    # AmneziaWG obfuscation: `awg setconf/syncconf` accepts these in
    # [Interface]; dropping them would silently de-obfuscate a live AWG
    # interface on the first peer sync.
    "jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4",
    # 3.1 additions: same reasoning — dropping S3/S4, the signature
    # packets or the header protection key on the first peer sync
    # would silently de-obfuscate (or break) a live 3.1 interface.
    "s3", "s4", "i1", "i2", "i3", "i4", "i5",
    "headerprotectionkey", "contentpaddingaddition",
    "randomtrailers", "disablecookies",
}
_STRIPPED_PEER_KEYS = {"publickey", "presharedkey", "allowedips", "persistentkeepalive"}


def strip_config(config_text: str) -> str:
    """`wg-quick strip` equivalent: keep only keys `wg setconf/syncconf` know.

    Deterministic re-implementation (we cannot rely on wg-quick being present
    at strip time in minimal containers).
    """
    sections: list[list[str]] = []
    current: list[str] = []
    section = ""
    for raw in config_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            current = [line.lower()]
            sections.append(current)
            section = line.strip("[]").strip().lower()
            current[0] = f"[{'Interface' if section == 'interface' else 'Peer'}]"
            continue
        if "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        key_l = key.lower()
        if section == "interface" and key_l in _STRIPPED_IFACE_KEYS:
            current.append(f"{key} = {value}")
        elif section == "peer" and key_l in _STRIPPED_PEER_KEYS:
            current.append(f"{key} = {value}")
    # drop empty sections (e.g. an Interface with no kept keys is still valid)
    rendered = ["\n".join(sec) for sec in sections if len(sec) > 1 or sec[0] == "[Peer]"]
    return "\n\n".join(rendered) + "\n"


def render_client(
    *,
    private_key: str,
    address: str,
    server_public_key: str,
    endpoint_host: str,
    endpoint_port: int,
    preshared_key: str | None = None,
    dns: list[str] | None = None,
    allowed_ips: tuple[str, ...] = ("0.0.0.0/0", "::/0"),
    persistent_keepalive: int = 25,
    mtu: int | None = None,
    awg: AwgParams | None = None,
) -> str:
    """Client-side INI (the sealed payload for the app / QR).

    With ``awg`` set the payload is an AmneziaWG client config: the
    obfuscation lines live in [Interface] and MUST match the server's.
    """
    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {address}",
    ]
    if awg is not None:
        lines += awg.ini_lines()
    if dns:
        lines.append(f"DNS = {', '.join(dns)}")
    if mtu:
        lines.append(f"MTU = {mtu}")
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {server_public_key}",
    ]
    if preshared_key:
        lines.append(f"PresharedKey = {preshared_key}")
    lines += [
        f"AllowedIPs = {', '.join(allowed_ips)}",
        f"Endpoint = {endpoint_host}:{endpoint_port}",
        f"PersistentKeepalive = {persistent_keepalive}",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------- #
# IP allocation                                                          #
# ---------------------------------------------------------------------- #

def allocate_address(subnet: str, taken: set[str]) -> str:
    """Pick the lowest free host address in *subnet* as a /32 (or /128).

    The first host is always reserved for the server (see :func:`server_address`).
    Deterministic (lowest-first) → stable assignments across restarts when
    the set of accounts is unchanged.
    """
    network = ipaddress.ip_network(subnet, strict=False)
    hosts = network.hosts()
    server_ip = next(hosts, None)
    if server_ip is None:
        raise ValueError(f"subnet {subnet} has no usable host addresses")
    for host in hosts:  # iteration starts at the second host
        candidate = f"{host}/{network.max_prefixlen}"
        if candidate not in taken:
            return candidate
    raise ValueError(f"subnet {subnet} exhausted — no free peer addresses")


def server_address(subnet: str) -> str:
    """Interface address of the server inside *subnet* (first host)."""
    network = ipaddress.ip_network(subnet, strict=False)
    first = next(iter(network.hosts()), None)
    if first is None:  # pragma: no cover - /32 subnets are useless for servers
        raise ValueError(f"subnet {subnet} has no usable host address")
    return f"{first}/{network.prefixlen}"
