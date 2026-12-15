#!/usr/bin/env bash
# Sales panel installer for a SEPARATE server (spec §1.5).
# The one command generated in the main panel's «پنل فروش» tab looks like:
#   curl -fsSL 'https://MAIN/api/zagros/sales-panel/install.sh?token=…' \
#     | sudo bash -s -- --main-url https://MAIN --token … \
#         --fingerprint … --port 8643 --domain shop.example.com \
#         --email ops@example.com
# The token is one-time (30 min). No permanent secret rides in the command:
# the bridge API key is minted by the main panel at pairing and delivered
# only in the pairing response, after the fingerprint check.
set -euo pipefail

MAIN_URL="" TOKEN="" FINGERPRINT="" PORT="8643" DOMAIN="" EMAIL=""
INSTALL_DIR="/opt/sales-panel" DATA_DIR="/var/lib/sales-panel"
while [ $# -gt 0 ]; do
  case "$1" in
    --main-url) MAIN_URL="$2"; shift 2;;
    --token) TOKEN="$2"; shift 2;;
    --fingerprint) FINGERPRINT="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    --domain) DOMAIN="$2"; shift 2;;
    --email) EMAIL="$2"; shift 2;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    --data-dir) DATA_DIR="$2"; shift 2;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[ -n "$MAIN_URL" ] && [ -n "$TOKEN" ] && [ -n "$FINGERPRINT" ] || {
  echo "missing --main-url/--token/--fingerprint (use the command from the main panel)" >&2
  exit 2; }
[ "$(id -u)" = "0" ] || { echo "run with sudo" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 2; }

echo "== [1/5] download sales panel package from main panel =="
mkdir -p "$INSTALL_DIR" "$DATA_DIR"
chmod 700 "$DATA_DIR"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$MAIN_URL/api/zagros/sales-panel/package.tar.gz?token=$TOKEN" \
  -o "$TMP/package.tar.gz"
tar -xzf "$TMP/package.tar.gz" -C "$INSTALL_DIR"

echo "== [2/5] pairing with main panel (fingerprint check) =="
PAIR_JSON="$TMP/pair.json"
curl -fsSL -X POST "$MAIN_URL/api/zagros/sales-panel/pair" \
  -H 'Content-Type: application/json' \
  -d "{\"token\":\"$TOKEN\",\"port\":$PORT,\"domain\":\"$DOMAIN\"}" \
  -o "$PAIR_JSON"
python3 - "$PAIR_JSON" "$FINGERPRINT" "$DATA_DIR" "$PORT" "$DOMAIN" <<'PY'
import json, os, secrets, sys
pair = json.load(open(sys.argv[1]))
expected_fp, data_dir, port, domain = sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
if pair.get("fingerprint") != expected_fp:
    sys.exit("FINGERPRINT MISMATCH — refusing the bridge key. "
             "Generate a fresh install command in the main panel.")
config = {
    "port": port, "bind": "0.0.0.0", "data_dir": data_dir,
    "main_panel_url": pair["main_panel_url"],
    "api_key": pair["api_key"], "fingerprint": pair["fingerprint"],
    "domain": domain,
    "pairing_secret": secrets.token_urlsafe(24),
}
path = os.path.join(data_dir, "config.json")
with open(path, "w") as fh:
    json.dump(config, fh)
os.chmod(path, 0o600)
print("paired with", pair["main_panel_url"])
PY

echo "== [3/5] TLS =="
if [ -n "$DOMAIN" ]; then
  if command -v certbot >/dev/null; then
    certbot certonly --standalone --non-interactive --agree-tos \
      ${EMAIL:+--email "$EMAIL"} ${EMAIL:- --register-unsafely-without-email} \
      -d "$DOMAIN" || echo "certbot failed — panel will start on HTTP; fix DNS and re-run"
    LIVE="/etc/letsencrypt/live/$DOMAIN"
    if [ -f "$LIVE/fullchain.pem" ]; then
      python3 - "$DATA_DIR/config.json" "$LIVE" <<'PY'
import json, sys
path, live = sys.argv[1], sys.argv[2]
cfg = json.load(open(path))
cfg["tls_cert"] = f"{live}/fullchain.pem"
cfg["tls_key"] = f"{live}/privkey.pem"
json.dump(cfg, open(path, "w"))
PY
    fi
  else
    echo "certbot not installed — starting on HTTP; install certbot for HTTPS"
  fi
else
  echo "no domain given — starting on HTTP (add a domain for HTTPS)"
fi

echo "== [4/5] systemd service =="
cat > /etc/systemd/system/sales-panel.service <<UNIT
[Unit]
Description=Sales panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$(command -v python3) $INSTALL_DIR/app.py --config $DATA_DIR/config.json
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now sales-panel.service

echo "== [5/5] health check =="
SCHEME=http
grep -q tls_cert "$DATA_DIR/config.json" && SCHEME=https
for i in $(seq 1 30); do
  if curl -fsk "$SCHEME://127.0.0.1:$PORT/healthz" >/dev/null; then
    echo "sales panel is up: $SCHEME://${DOMAIN:-$(hostname -I | awk '{print $1}')}:$PORT/"
    echo "open it and create the owner account (2FA enrolment is required)."
    exit 0
  fi
  sleep 2
done
echo "service did not become healthy; check: journalctl -u sales-panel -n 50" >&2
exit 1
