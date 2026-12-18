#!/usr/bin/env bash
# Install the optional Zagros sales panel (AmoBot fork) as an isolated
# Docker Compose project, separate from the Zagros panel itself.
#
# - Zagros must already be installed and working; this script never
#   touches the Zagros panel, its database, or its containers.
# - No secret is baked into this script or the generated files. The
#   database password is generated on this host and kept in a
#   chmod-600 .env file. The Zagros URL, the Zagros API key and the
#   Telegram bot token are entered by the operator in the web
#   installer / panel afterwards -- never pass them to this script.
# - Re-running is safe: an existing .env, config.php and storage/
#   are preserved, so the same command also applies a newer release
#   zip (back up first; see docs/sales-panel-fa.md).
#
# Usage:
#   bash scripts/install-sales-panel.sh
#
# Non-interactive overrides (environment variables):
#   SALES_INSTALL_DIR   install directory   (default: /opt/zagros-sales)
#   SALES_BIND          bind address        (default: 127.0.0.1)
#   SALES_PORT          host port           (default: 8080)
#   SALES_RELEASE_ZIP   path or https URL of the signed release zip
#   SALES_APP_MEM       app memory cap      (default: 512m)
#   SALES_DB_MEM        database memory cap (default: 512m)
#   SALES_YES=1         do not ask for confirmation
set -euo pipefail

INSTALL_DIR="${SALES_INSTALL_DIR:-/opt/zagros-sales}"
BIND_ADDR="${SALES_BIND:-127.0.0.1}"
HOST_PORT="${SALES_PORT:-8080}"
RELEASE_ZIP="${SALES_RELEASE_ZIP:-}"
APP_MEM="${SALES_APP_MEM:-512m}"
DB_MEM="${SALES_DB_MEM:-512m}"
ASSUME_YES="${SALES_YES:-0}"

log() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

prompt() {
    # prompt <varname> <question> <default>
    local var_name="$1" question="$2" default_value="$3" answer=""
    if [ -t 0 ]; then
        read -r -p "$question [$default_value]: " answer || answer=""
    fi
    if [ -z "$answer" ]; then
        answer="$default_value"
    fi
    printf -v "$var_name" '%s' "$answer"
}

# ---------------------------------------------------------------- checks
command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install Docker first, then re-run."
docker compose version >/dev/null 2>&1 || die "The Docker Compose plugin is missing (docker compose)."
command -v curl >/dev/null 2>&1 || die "curl is required."
if ! command -v unzip >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
    die "Either unzip or python3 is required to unpack the release zip."
fi

log "Zagros sales panel (optional, separate install)"
log "Zagros itself must already be installed and reachable over HTTPS."
log ""

prompt INSTALL_DIR "Install directory" "$INSTALL_DIR"
prompt BIND_ADDR "Bind address (keep 127.0.0.1 behind a TLS reverse proxy)" "$BIND_ADDR"
prompt HOST_PORT "Host port" "$HOST_PORT"
if [ -z "$RELEASE_ZIP" ]; then
    prompt RELEASE_ZIP "Release zip path or https URL (signed fork release)" ""
fi
[ -n "$RELEASE_ZIP" ] || die "A release zip path or https URL is required."

case "$HOST_PORT" in
    ''|*[!0-9]*) die "Port must be a number: $HOST_PORT" ;;
esac

if [ "$ASSUME_YES" != "1" ] && [ -t 0 ]; then
    confirm=""
    read -r -p "Install into $INSTALL_DIR on $BIND_ADDR:$HOST_PORT ? [y/N]: " confirm || confirm=""
    case "$confirm" in
        y|Y|yes|YES) ;;
        *) die "Aborted by operator." ;;
    esac
fi

# ---------------------------------------------------------------- layout
mkdir -p "$INSTALL_DIR/app" "$INSTALL_DIR/backups"
cd "$INSTALL_DIR"

# Database credentials: generated once on this host, reused on re-runs.
if [ ! -f .env ]; then
    if command -v openssl >/dev/null 2>&1; then
        db_password="$(openssl rand -hex 24)"
        db_root_password="$(openssl rand -hex 24)"
    else
        db_password="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        db_root_password="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    umask 077
    {
        printf 'DB_NAME=amobot\n'
        printf 'DB_USER=amobot\n'
        printf 'DB_PASSWORD=%s\n' "$db_password"
        printf 'DB_ROOT_PASSWORD=%s\n' "$db_root_password"
        printf 'SALES_BIND=%s\n' "$BIND_ADDR"
        printf 'SALES_PORT=%s\n' "$HOST_PORT"
        printf 'SALES_APP_MEM=%s\n' "$APP_MEM"
        printf 'SALES_DB_MEM=%s\n' "$DB_MEM"
    } > .env
    chmod 600 .env
    log "Generated database credentials in $INSTALL_DIR/.env (chmod 600)."
else
    log "Keeping existing $INSTALL_DIR/.env (database credentials unchanged)."
    # Keep bind/port/caps in .env in step with this run's answers.
    tmp_env="$(mktemp)"
    grep -v -E '^(SALES_BIND|SALES_PORT|SALES_APP_MEM|SALES_DB_MEM)=' .env > "$tmp_env" || true
    {
        printf 'SALES_BIND=%s\n' "$BIND_ADDR"
        printf 'SALES_PORT=%s\n' "$HOST_PORT"
        printf 'SALES_APP_MEM=%s\n' "$APP_MEM"
        printf 'SALES_DB_MEM=%s\n' "$DB_MEM"
    } >> "$tmp_env"
    chmod 600 "$tmp_env"
    mv "$tmp_env" .env
fi

# ------------------------------------------------------------- release zip
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

zip_path="$work_dir/release.zip"
case "$RELEASE_ZIP" in
    https://*)
        log "Downloading release zip..."
        curl -fsSL "$RELEASE_ZIP" -o "$zip_path"
        ;;
    http://*)
        die "Refusing a plain http:// release URL; use https:// or a local file."
        ;;
    *)
        [ -f "$RELEASE_ZIP" ] || die "Release zip not found: $RELEASE_ZIP"
        cp "$RELEASE_ZIP" "$zip_path"
        ;;
esac

mkdir -p "$work_dir/unpacked"
if command -v unzip >/dev/null 2>&1; then
    unzip -q "$zip_path" -d "$work_dir/unpacked"
else
    python3 -m zipfile -e "$zip_path" "$work_dir/unpacked"
fi

# A release zip holds one top folder (amobot-<version>/) or the files
# directly; find the folder that contains public/index.php.
src_dir=""
if [ -f "$work_dir/unpacked/public/index.php" ]; then
    src_dir="$work_dir/unpacked"
else
    for candidate in "$work_dir/unpacked"/*/; do
        if [ -f "${candidate}public/index.php" ]; then
            src_dir="${candidate%/}"
            break
        fi
    done
fi
[ -n "$src_dir" ] || die "This zip does not look like a sales-panel release (no public/index.php)."

# Preserve the shop's own files across an update, replace the rest.
preserve_dir="$work_dir/preserve"
mkdir -p "$preserve_dir"
if [ -f app/config.php ]; then
    cp -a app/config.php "$preserve_dir/config.php"
fi
if [ -d app/storage ]; then
    cp -a app/storage "$preserve_dir/storage"
fi

rm -rf app.old
if [ -d app ]; then
    mv app app.old
fi
mkdir -p app
cp -a "$src_dir"/. app/
rm -rf app.old

if [ -f "$preserve_dir/config.php" ]; then
    cp -a "$preserve_dir/config.php" app/config.php
    log "Preserved existing config.php."
fi
if [ -d "$preserve_dir/storage" ]; then
    rm -rf app/storage
    cp -a "$preserve_dir/storage" app/storage
    log "Preserved existing storage/."
fi
mkdir -p app/storage
chmod 700 app/storage || true
if [ -f app/config.php ]; then
    chmod 600 app/config.php || true
fi

# ------------------------------------------------------- generated runtime
cat > Dockerfile <<'DOCKERFILE'
FROM php:8.4-apache
# Extensions the shop needs (see its Installation docs). sodium/zip/gd
# enable in-panel signed updates and the QR card.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      curl libzip-dev libonig-dev libpng-dev libjpeg-dev libfreetype6-dev \
 && docker-php-ext-configure gd --with-freetype --with-jpeg \
 && docker-php-ext-install -j"$(nproc)" pdo_mysql bcmath mbstring zip gd sodium \
 && a2enmod rewrite \
 && sed -i 's|DocumentRoot /var/www/html|DocumentRoot /var/www/html/public|' \
      /etc/apache2/sites-available/000-default.conf \
 && printf 'upload_max_filesize=10M\npost_max_size=12M\nmemory_limit=256M\n' \
      > /usr/local/etc/php/conf.d/sales-panel.ini \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /var/www/html
DOCKERFILE

cat > docker-compose.yml <<'COMPOSE'
# Generated by scripts/install-sales-panel.sh -- isolated from Zagros:
# its own network, volumes and resource caps; the database is never
# published. Secrets live only in ./.env (chmod 600).
services:
  app:
    build: .
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    ports:
      - "${SALES_BIND:-127.0.0.1}:${SALES_PORT:-8080}:80"
    volumes:
      - ./app:/var/www/html
    mem_limit: "${SALES_APP_MEM:-512m}"
    cpus: 1.0
    pids_limit: 256
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - SETUID
      - SETGID
      - NET_BIND_SERVICE
    command: >
      sh -c "mkdir -p storage && chown -R www-data:www-data storage &&
             [ -f config.php ] && chown www-data:www-data config.php || true;
             exec apache2-foreground"
    healthcheck:
      test: ["CMD-SHELL", "curl -s -o /dev/null http://127.0.0.1/"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 20s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  cron:
    build: .
    restart: unless-stopped
    depends_on:
      - app
    volumes:
      - ./app:/var/www/html
    mem_limit: 256m
    cpus: 0.5
    pids_limit: 128
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - SETUID
      - SETGID
    # The shop's scheduler, once a minute (same as the host cron line
    # in the shared-hosting install). Errors before the web installer
    # has run are expected and ignored.
    command: >
      sh -c "while true; do
               su -s /bin/sh www-data -c 'php bin/console schedule:run --quiet' || true;
               sleep 60;
             done"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  db:
    image: mariadb:11
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: "${DB_NAME}"
      MARIADB_USER: "${DB_USER}"
      MARIADB_PASSWORD: "${DB_PASSWORD}"
      MARIADB_ROOT_PASSWORD: "${DB_ROOT_PASSWORD}"
    volumes:
      - db-data:/var/lib/mysql
    mem_limit: "${SALES_DB_MEM:-512m}"
    cpus: 1.0
    pids_limit: 256
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 10s
      timeout: 5s
      retries: 12
      start_period: 30s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

volumes:
  db-data:
COMPOSE

# ------------------------------------------------------------------- start
log "Building and starting the sales panel (first build takes a while)..."
docker compose up -d --build

log "Waiting for the web installer / panel to answer..."
health_url="http://${BIND_ADDR}:${HOST_PORT}/"
attempt=0
until curl -s -o /dev/null "$health_url"; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 60 ]; then
        docker compose ps || true
        die "No answer from $health_url after 60 tries. Check: cd $INSTALL_DIR && docker compose logs app db"
    fi
    sleep 2
done
log "Health check OK: $health_url answers."

cat <<EOF

Done. The sales panel runs separately from Zagros in $INSTALL_DIR.

Next steps (full Persian guide: docs/sales-panel-fa.md):
  1. Put a TLS reverse proxy in front of $BIND_ADDR:$HOST_PORT and
     point your shop domain (e.g. shop.example.com) at it.
     Telegram webhooks require https://.
  2. Open the shop address and run the web installer. The install
     key is in: $INSTALL_DIR/app/storage/install-key.txt
  3. In the installer's database step use:
       host: db   database/user: see DB_NAME / DB_USER in $INSTALL_DIR/.env
       password:  grep DB_PASSWORD $INSTALL_DIR/.env
  4. Enter the Telegram bot token yourself in the installer/panel,
     then register the webhook in the panel settings.
  5. In Zagros, create a limited rep admin (only the service(s) you
     sell) and an API key with read+write scope -- never the owner
     key, never sudo. Add the server in the sales panel with the
     native Zagros driver, entering the Zagros URL and that key
     yourself. Do not paste tokens or keys into chat or git.

Useful commands:
  cd $INSTALL_DIR && docker compose ps
  cd $INSTALL_DIR && docker compose logs -f app
  cd $INSTALL_DIR && docker compose down        # stop (data is kept)
EOF
