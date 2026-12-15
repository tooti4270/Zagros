"""OpenConnect (ocserv) provider identity."""
from __future__ import annotations

from app.cores.types import FeatureAvailability


def provider_capability(*, installed: bool) -> dict:
    return {
        "provider": "openconnect",
        "engine": "ocserv",
        "chips": ["openconnect"],
        "dataplane": "openconnect_server",
        "direction": "inbound",
        "state": (FeatureAvailability.SUPPORTED.value if installed
                  else FeatureAvailability.NOT_INSTALLED.value),
        "control": "tcp+udp/same-port (TLS + DTLS)",
        "authentication": "username/password (ocserv plain passwd file)",
        "encryption": "TLS (server certificate) + DTLS",
        "accounting": (
            "per-user: occtl session counters (RX/TX) for interim polls + "
            "ocserv disconnect-script finals (STATS_BYTES_IN/OUT) in a "
            "durable ledger — counted exactly once"
        ),
        "label": "OpenConnect",
        "reason": (
            "Standalone ocserv daemon: per-user username/password accounts, "
            "TLS server certificate, occtl-managed sessions."
        ),
    }
