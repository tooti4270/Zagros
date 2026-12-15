"""Parser for ``occtl --json show users``.

occtl's JSON user rows carry the session's cumulative counters as string
numbers under ``RX`` / ``TX`` (verified against ocserv's occtl output
schema): RX is bytes received by the server (client uplink), TX bytes
sent (client downlink). ``ID`` is the ocserv session id — the stable key
that ties an interim poll to the disconnect-script final for the same
session.
"""
from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class OcservSession:
    session_id: str
    username: str
    remote_ip: str = ""
    virtual_ipv4: str = ""
    device: str = ""
    rx_bytes: int = 0  # received by server: client uplink
    tx_bytes: int = 0  # sent by server: client downlink
    connected_at_epoch: int = 0


def _int(value: object) -> int:
    try:
        return max(0, int(str(value)))
    except (TypeError, ValueError):
        return 0


def parse_occtl_users(text: str) -> list[OcservSession]:
    try:
        rows = json.loads(text or "")
    except ValueError:
        return []
    if isinstance(rows, dict):
        rows = rows.get("users") or []
    if not isinstance(rows, list):
        return []
    sessions: list[OcservSession] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        username = str(row.get("Username") or "")
        session_id = str(row.get("ID") or "")
        if not username or not session_id:
            continue
        sessions.append(OcservSession(
            session_id=session_id,
            username=username,
            remote_ip=str(row.get("Remote IP") or ""),
            virtual_ipv4=str(row.get("IPv4") or ""),
            device=str(row.get("Device") or ""),
            rx_bytes=_int(row.get("RX")),
            tx_bytes=_int(row.get("TX")),
            connected_at_epoch=_int(row.get("raw_connected_at")),
        ))
    return sessions
