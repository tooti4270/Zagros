"""IPsec family provider identity (strongSwan).

One installable family, two chips:

* ``ikev2`` — per-user road-warrior VPN. The server authenticates with an
  X.509 certificate; each Clients-system user authenticates with
  EAP-MSCHAPv2 (username/password) provisioned as a swanctl ``eap`` secret.
  Usage is per user, from charon CHILD_SA counters (vici / ``swanctl
  --list-sas --raw``).
* ``gre`` — site-to-site tunnel between two fixed endpoints. GRE has no
  user concept at all, so accounting is honestly **per inbound** (kernel
  interface byte counters), never faked per user. An optional IPsec
  transport-mode connection (PSK) can protect the GRE traffic on the same
  charon instance.
"""
from __future__ import annotations

from app.cores.types import FeatureAvailability


def provider_capability(*, installed: bool) -> dict:
    return {
        "provider": "strongswan",
        "family": "IPsec",
        "engine": "strongswan-charon",
        "chips": ["ikev2", "gre"],
        "dataplane": "ipsec_family_server",
        "direction": "inbound",
        "state": (FeatureAvailability.SUPPORTED.value if installed
                  else FeatureAvailability.NOT_INSTALLED.value),
        "ikev2": {
            "control": "udp/500+udp/4500",
            "server_auth": "x509-certificate",
            "user_auth": "EAP-MSCHAPv2",
            "accounting": "per-user (persistent per-pool-IP nftables counters; burst-session tails survive SA teardown)",
            "per_user_accounts": True,
        },
        "gre": {
            "carrier": "gre/47",
            "model": "site-to-site, fixed remote endpoint",
            "encryption": "none (optional IPsec transport-mode PSK protection)",
            "accounting": "per-inbound (kernel interface counters)",
            "per_user_accounts": False,
        },
        "label": "IPsec",
        "reason": (
            "One strongSwan (charon) install serves both chips: IKEv2 "
            "road-warrior users via swanctl/vici provisioning, and GRE "
            "site-to-site tunnels as kernel interfaces (optionally "
            "IPsec-protected on the same charon)."
        ),
    }
