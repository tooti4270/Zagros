"""Shared PKI helpers for core backends.

Single home for the self-signed-certificate generation that several QUIC
cores (hysteria2, tuic) need when the operator does not supply their own
TLS material. OpenVPN keeps its own mini-CA flow (CA + server signing)
inside its backend — that is genuinely different logic, not duplication.
"""
from __future__ import annotations

import os
import shutil
import subprocess

from app.cores.exceptions import CoreError


def ensure_self_signed_cert(
    cert_path: str,
    key_path: str,
    common_name: str,
    *,
    days: int = 3650,
) -> tuple[str, str]:
    """Materialize an ECDSA (P-256) self-signed certificate if absent.

    Idempotent: existing material is reused untouched. The private key is
    chmod 0600. Raises :class:`CoreError` when openssl is unavailable or
    generation fails — callers surface an honest CORE_ERROR status rather
    than running half-configured.
    """
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return cert_path, key_path
    if shutil.which("openssl") is None:
        raise CoreError("openssl not found — provide cert/key paths in settings.")
    os.makedirs(os.path.dirname(cert_path) or ".", exist_ok=True)
    proc = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:P-256",
         "-keyout", key_path, "-out", cert_path,
         "-days", str(days), "-nodes", "-subj", f"/CN={common_name}"],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        raise CoreError(f"openssl self-signed cert failed: {proc.stderr.strip()}")
    os.chmod(key_path, 0o600)
    return cert_path, key_path

import ipaddress
import re
import socket


def desired_sans(identities) -> list[str]:
    """OpenSSL SAN entries for identities + resolved IPs of hostnames.

    Clients dial either the advertised domain or the server IP and verify
    the certificate against whichever they dialled, so the cert must carry
    both, plus the core's stable fallback name.
    """
    sans: list[str] = []
    def add(entry: str) -> None:
        if entry not in sans:
            sans.append(entry)
    for raw in identities:
        value = str(raw or "").strip().rstrip(".")
        if not value:
            continue
        try:
            add(f"IP:{ipaddress.ip_address(value)}")
            continue
        except ValueError:
            pass
        add(f"DNS:{value}")
        if "." not in value:
            continue
        try:
            for info in socket.getaddrinfo(value, None):
                add(f"IP:{info[4][0]}")
        except OSError:
            pass
    return sans


def cert_sans(cert_path: str) -> set[str]:
    """Existing SAN entries of a PEM cert (empty set if unreadable)."""
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-ext",
             "subjectAltName"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return set()
    out: set[str] = set()
    for dns in re.findall(r"DNS:([^,\s]+)", proc.stdout or ""):
        out.add(f"DNS:{dns.rstrip('.')}")
    for ip in re.findall(r"IP Address:([^,\s]+)", proc.stdout or ""):
        try:
            out.add(f"IP:{ipaddress.ip_address(ip)}")
        except ValueError:
            out.add(f"IP:{ip}")
    return out


def san_drift(cert_path: str, identities) -> bool:
    """True when the cert is missing any desired SAN (reissue needed)."""
    if not os.path.isfile(cert_path):
        return True
    return not set(desired_sans(identities)).issubset(cert_sans(cert_path))
