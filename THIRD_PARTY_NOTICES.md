# Third-party notices

## ACCEL-PPP 1.14.0

The optional, default-disabled independent PPTP provider executes ACCEL-PPP as
a separate process.

- Project: https://github.com/accel-ppp/accel-ppp
- Version: 1.14.0
- Commit: `048d31cb446879e0d1a1471b4ab99135a92bf289`
- License: GNU General Public License, version 2 only
- Source and checksum: `vendor/accel-ppp/manifest.json`

The container includes the exact corresponding source archive, its manifest,
and the upstream `COPYING` file under
`/usr/share/doc/zagros/accel-ppp-1.14.0/`.

ACCEL-PPP is not linked into Zagros. It is invoked as an independent daemon and
communicates through a loopback management socket and provider-owned files.

## Hysteria2 (apernet) 2.14.0

The optional standalone Hysteria2 core executes the official apernet
Hysteria2 daemon as a separate process.

- Project: https://github.com/apernet/hysteria
- Version: app/v2.14.0
- License: MIT
- Binary: pinned upstream release asset, SHA-256 verified at install
  (hashes in `app/cores/drivers/hysteria2_apernet/backend.py`)

Hysteria2 is not linked into Zagros. It is invoked as an independent
daemon and communicates through loopback HTTP auth/stats callbacks.

## Telemt 3.5.17

The optional Telegram WEB core executes the official telemt daemon as a
separate process.

- Project: https://github.com/telemt/telemt
- Version: 3.5.17
- License: TELEMT Public License 3.3 (permissive; copyright and license
  notices preserved — see the upstream LICENSE file)
- Binary: pinned upstream release asset (musl), SHA-256 verified at
  install (hashes in `app/cores/drivers/telegram_web/backend.py`)

Telemt is not linked into Zagros. It is invoked as an independent daemon
and communicates through loopback HTTP (WEB listener, control API,
Prometheus metrics) behind an HAProxy TLS terminator.
