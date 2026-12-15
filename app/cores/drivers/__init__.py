"""Built-in core drivers.

Each core lives in its own subpackage and self-registers on import:

    drivers/
    ├── xray/          # XrayDriver       (port of legacy app/xray)
    ├── singbox/       # SingBoxDriver    (config-render + v2ray stats API;
    │ # serves Hysteria2 + TUIC natively —
    │                   #  the standalone hy2/tuic cores folded into it, see
    │                   #  app/cores/consolidation.py for the rationale)
    ├── wireguard/     # WireGuardDriver  (wg syncconf, key rotation, QR)
    ├── openvpn/       # OpenVPNDriver    (management interface)
    ├── ssh/           # SSHTunnelDriver  (real unix accounts)
    ├── softether/     # SoftEtherDriver  (vpncmd hub management)
    ├── mieru/         # MieruDriver      (upstream mita server daemon)
    ├── trusttunnel/   # TrustTunnelDriver (upstream TrustTunnel endpoint)
    ├── strongswan/    # StrongSwanDriver (IPsec family: IKEv2 + GRE)
    ├── openconnect/   # OpenConnectDriver (ocserv)
    ├── webproxy/      # WebProxyDriver   (upstream GOST v3: HTTP/SOCKS5)
    ├── veilway/       # VeilwayDriver    (upstream Veilway node: udp-obfs/ws/tls/fronted)
    ├── telegram_web/  # TelegramWebDriver (upstream telemt WEB proxy)
    └── hysteria2_apernet/ # Hysteria2ApernetDriver (official apernet daemon;
                       #  external HTTP auth + Traffic Stats API + native kick —
                       #  distinct from sing-box's built-in hysteria2 protocol)

``discover_builtin()`` imports every subpackage — no central list to maintain.
"""
