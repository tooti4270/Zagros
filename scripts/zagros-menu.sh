#!/bin/bash
# Zagros management menu — interactive host-terminal menu (Over-Panel §5).
# Wraps the existing `zagros` host CLI; adds the pieces it lacked:
# firewall (ufw), SSL status, BBR toggle, speedtest, dashboard-path reset.
# Install: sudo install -m 755 scripts/zagros-menu.sh /usr/local/bin/zagros-menu
# Non-interactive use: zagros-menu <command> [args]  (status|logs|bbr|…)
set -u

ZAGROS_BIN="${ZAGROS_BIN:-zagros}"
ENV_FILE="${ZAGROS_ENV:-/opt/zagros/.env}"

say() { printf '%s\n' "$*"; }
pause() { read -r -p "Enter…" _ || true; }
confirm() { read -r -p "$1 [y/N] " a; [ "$a" = "y" ] || [ "$a" = "Y" ]; }

cmd_status() { sudo "$ZAGROS_BIN" status; }
cmd_logs() { sudo "$ZAGROS_BIN" logs --tail "${1:-100}"; }
cmd_restart() { sudo "$ZAGROS_BIN" restart; }
cmd_update() { sudo "$ZAGROS_BIN" update "$@"; }
cmd_backup() { sudo "$ZAGROS_BIN" backup; }
cmd_cores() { sudo "$ZAGROS_BIN" cores; }

cmd_reset_admin() {
  say "Reset panel admin (username/password) — ریست مدیر پنل"
  sudo "$ZAGROS_BIN" advanced reset-admin
}

cmd_reset_path() {
  # Dashboard path lives in .env (DASHBOARD_PATH); restart applies it.
  local current new
  current="$(sudo grep -E '^DASHBOARD_PATH=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
  say "Current dashboard path / مسیر فعلی: ${current:-/dashboard/}"
  read -r -p "New path (e.g. /panel-xyz/) — مسیر جدید: " new
  [ -n "$new" ] || { say "cancelled"; return; }
  case "$new" in /*/) ;; *) say "path must start and end with / — مسیر باید با / شروع و تمام شود"; return 1;; esac
  if sudo grep -qE '^DASHBOARD_PATH=' "$ENV_FILE"; then
    sudo sed -i "s|^DASHBOARD_PATH=.*|DASHBOARD_PATH=$new|" "$ENV_FILE"
  else
    echo "DASHBOARD_PATH=$new" | sudo tee -a "$ENV_FILE" >/dev/null
  fi
  say "saved — restarting panel to apply…"
  cmd_restart
}

cmd_ssl() {
  say "== certificates on disk / گواهی‌ها =="
  sudo ls -la /var/lib/zagros/certs 2>/dev/null || say "(no certs dir)"
  for crt in /var/lib/zagros/certs/*.crt /etc/letsencrypt/live/*/fullchain.pem; do
    [ -f "$crt" ] || continue
    say "-- $crt"
    openssl x509 -in "$crt" -noout -subject -enddate 2>/dev/null || true
  done
  say "Renewal runs automatically inside the panel (ACME sweep);"
  say "issue/renew from Settings → Domain & SSL, or Certificates page."
}

cmd_firewall() {
  if ! command -v ufw >/dev/null; then
    say "ufw is not installed — نصب نیست. Install: sudo apt install ufw"
    return 1
  fi
  while true; do
    say ""
    say "Firewall (ufw) — فایروال"
    say " 1) status/list   2) allow port   3) deny port"
    say " 4) enable        5) disable      0) back"
    read -r -p "> " c
    case "$c" in
      1) sudo ufw status numbered ;;
      2) read -r -p "port[/proto] e.g. 443/tcp: " p; [ -n "$p" ] && sudo ufw allow "$p" ;;
      3) read -r -p "port[/proto]: " p
         if [ -n "$p" ] && confirm "Deny $p? SSH/panel ports could lock you out."; then
           sudo ufw deny "$p"
         fi ;;
      4) confirm "Enable ufw? Make sure SSH is allowed first." && sudo ufw enable ;;
      5) confirm "Disable ufw?" && sudo ufw disable ;;
      0|"") return ;;
      *) say "?" ;;
    esac
  done
}

cmd_bbr() {
  local cur
  cur="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?')"
  say "congestion_control=$cur qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)"
  if [ "${1:-}" = "on" ] || { [ -z "${1:-}" ] && [ "$cur" != "bbr" ]; }; then
    sudo modprobe tcp_bbr 2>/dev/null || true
    sudo sysctl -w net.core.default_qdisc=fq
    sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
    # persist across reboot
    printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' \
      | sudo tee /etc/sysctl.d/99-zagros-bbr.conf >/dev/null
    say "BBR on (persisted in /etc/sysctl.d/99-zagros-bbr.conf)"
  else
    sudo sysctl -w net.ipv4.tcp_congestion_control=cubic
    sudo sysctl -w net.core.default_qdisc=fq_codel
    sudo rm -f /etc/sysctl.d/99-zagros-bbr.conf
    say "BBR off (cubic + fq_codel)"
  fi
}

cmd_speedtest() {
  # Cloudflare speed edge — no extra binary, honest method label.
  say "Speedtest (panel server ↔ Cloudflare edge)…"
  local down up
  down="$(curl -s -o /dev/null -w '%{speed_download}' \
    'https://speed.cloudflare.com/__down?bytes=25000000' --max-time 60)"
  up="$(head -c 10000000 /dev/zero | curl -s -o /dev/null -w '%{speed_upload}' \
    -X POST --data-binary @- 'https://speed.cloudflare.com/__up' --max-time 60)"
  awk -v d="$down" -v u="$up" 'BEGIN {
    printf "download: %.2f Mbps\nupload:   %.2f Mbps\n", d*8/1e6, u*8/1e6 }'
}

cmd_geo() {
  say "Geo databases are updated from the panel: Cores tab → Server tools,"
  say "or Activity → Geo. Scheduled updates live there too."
}

menu() {
  while true; do
    cat <<'EOF'

════════ Zagros management menu — منوی مدیریت زاگرس ════════
  1) Status            وضعیت پنل و هسته‌ها
  2) Logs              لاگ پنل
  3) Restart panel     ری‌استارت پنل
  4) Update panel      آپدیت پنل (با بکاپ و برگشت خودکار)
  5) Backup            بکاپ کامل
  6) Cores             هسته‌ها
  7) Reset admin       ریست یوزر/رمز مدیر
  8) Dashboard path    تغییر مسیر پنل
  9) SSL certificates  گواهی‌های SSL
 10) Firewall (ufw)    فایروال
 11) BBR on/off        روشن/خاموش BBR
 12) Speedtest         اسپیدتست سرور
 13) Geo databases     دیتابیس Geo
  0) Exit              خروج
EOF
    read -r -p "> " choice
    case "$choice" in
      1) cmd_status ;; 2) cmd_logs ;; 3) cmd_restart ;;
      4) cmd_update ;; 5) cmd_backup ;; 6) cmd_cores ;;
      7) cmd_reset_admin ;; 8) cmd_reset_path ;; 9) cmd_ssl ;;
      10) cmd_firewall ;; 11) cmd_bbr ;; 12) cmd_speedtest ;;
      13) cmd_geo ;;
      0|"") say "bye"; return 0 ;;
      *) say "unknown choice / گزینه نامعتبر" ;;
    esac
    pause
  done
}

case "${1:-menu}" in
  menu) menu ;;
  status) cmd_status ;;
  logs) shift; cmd_logs "$@" ;;
  restart) cmd_restart ;;
  update) shift; cmd_update "$@" ;;
  backup) cmd_backup ;;
  cores) cmd_cores ;;
  reset-admin) cmd_reset_admin ;;
  reset-path) cmd_reset_path ;;
  ssl) cmd_ssl ;;
  firewall) cmd_firewall ;;
  bbr) shift; cmd_bbr "$@" ;;
  speedtest) cmd_speedtest ;;
  geo) cmd_geo ;;
  help|-h|--help)
    say "usage: zagros-menu [menu|status|logs|restart|update|backup|cores|"
    say "       reset-admin|reset-path|ssl|firewall|bbr [on|off]|speedtest|geo]" ;;
  *) say "unknown command: $1 (try: zagros-menu help)"; exit 2 ;;
esac
