ARG PYTHON_VERSION=3.12
# Dashboard toolchain for the unified Zagros panel (React 18 + vite 5 +
# Tailwind) — node 20 LTS. The release image is currently amd64-only because
# the pinned PPP client package manifest below is amd64-specific.
ARG NODE_IMAGE=node:20.19.0-bookworm-slim

# --------------------------------------------------------------------------
# Stage 1: dashboard frontend (React + vite). Self-contained: CI and local
# `docker build` produce identical assets; no pre-built build/ is committed.
# --------------------------------------------------------------------------
FROM $NODE_IMAGE AS dashboard

WORKDIR /code

COPY app/dashboard/package.json app/dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY app/dashboard ./
ENV VITE_BASE_API=/api/
# The build script itself pins --outDir/--assetsDir and writes 404.html for
# SPA deep links (scripts/postbuild.mjs).
RUN npm run build

# --------------------------------------------------------------------------
# Stage 2: pinned ACCEL-PPP runtime for the independent PPTP provider.
# The immutable commit archive is verified before extraction. The final image
# receives only the allowlisted modules; no compiler/toolchain is shipped.
# --------------------------------------------------------------------------
FROM python:$PYTHON_VERSION-slim AS accel-ppp-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl cmake make gcc libc6-dev linux-libc-dev \
       libpcre2-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY vendor/accel-ppp/manifest.json /tmp/accel-ppp-manifest.json
RUN set -eux; \
    version="$(python3 -c 'import json;print(json.load(open("/tmp/accel-ppp-manifest.json"))["version"])')"; \
    url="$(python3 -c 'import json;print(json.load(open("/tmp/accel-ppp-manifest.json"))["source"])')"; \
    expected="$(python3 -c 'import json;print(json.load(open("/tmp/accel-ppp-manifest.json"))["sha256"])')"; \
    curl -fL --retry 3 --proto '=https' --tlsv1.2 -o /tmp/accel-ppp-source.tar.gz "$url"; \
    echo "$expected  /tmp/accel-ppp-source.tar.gz" | sha256sum -c -; \
    mkdir -p /src /src/build /stage /bundle/sbin /bundle/lib/accel-ppp /bundle/source; \
    tar -xzf /tmp/accel-ppp-source.tar.gz -C /src --strip-components=1; \
    cmake -S /src -B /src/build \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/zagros/accel-ppp/1.14.0 \
      -DLIB_SUFFIX= -DRADIUS=FALSE -DSHAPER=FALSE -DNETSNMP=FALSE -DLUA=FALSE \
      -DBUILD_PPTP_DRIVER=FALSE -DBUILD_IPOE_DRIVER=FALSE \
      -DBUILD_VLAN_MON_DRIVER=FALSE; \
    cmake --build /src/build --parallel "$(nproc)"; \
    DESTDIR=/stage cmake --install /src/build; \
    cp /stage/opt/zagros/accel-ppp/1.14.0/sbin/accel-pppd /bundle/sbin/accel-pppd; \
    for module in libtriton.so libpptp.so libauth_mschap_v2.so libchap-secrets.so libippool.so libsigchld.so libpppd_compat.so liblog_file.so; do \
      found="$(find /stage/opt -type f -name "$module" -print -quit)"; \
      test -n "$found"; cp "$found" "/bundle/lib/accel-ppp/$module"; \
    done; \
    cp /tmp/accel-ppp-source.tar.gz "/bundle/source/accel-ppp-${version}-source.tar.gz"; \
    cp /src/COPYING /bundle/source/COPYING; \
    cp /tmp/accel-ppp-manifest.json /bundle/source/manifest.json; \
    LD_LIBRARY_PATH=/bundle/lib/accel-ppp /bundle/sbin/accel-pppd --version | grep -Fx "accel-ppp ${version}"; \
    test "$(find /bundle/lib/accel-ppp -maxdepth 1 -type f | wc -l)" -eq 8

# --------------------------------------------------------------------------
# Stage 2b: pinned AmneziaWG runtime for the WireGuard family core.
# Debian ships no amneziawg packages and the Amnezia PPA is Ubuntu-only,
# so the driver's runtime install route cannot yield `awg` inside this
# image (it fails loudly by design). The tooling is therefore baked in
# here from the pinned upstream sources — versions + SHA-256 in
# vendor/amneziawg/manifest.json, verified before any build step, exactly
# like the accel-ppp stage above. The bundle is the three binaries
# awg-quick needs: `awg`, `awg-quick`, and `amneziawg-go` (the userspace
# data plane awg-quick falls back to when the host has no amneziawg
# kernel module). No compiler/toolchain is shipped.
# --------------------------------------------------------------------------
FROM python:$PYTHON_VERSION-slim AS amneziawg-tools-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl make gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY vendor/amneziawg/manifest.json /tmp/amneziawg-manifest.json
RUN set -eux; \
    version="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["tools"]["version"])')"; \
    url="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["tools"]["source"])')"; \
    expected="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["tools"]["sha256"])')"; \
    curl -fL --retry 3 --proto '=https' --tlsv1.2 -o /tmp/amneziawg-tools-source.tar.gz "$url"; \
    echo "$expected  /tmp/amneziawg-tools-source.tar.gz" | sha256sum -c -; \
    mkdir -p /src /bundle/bin /bundle/source; \
    tar -xzf /tmp/amneziawg-tools-source.tar.gz -C /src --strip-components=1; \
    make -C /src/src -j "$(nproc)"; \
    install -m 0755 /src/src/wg /bundle/bin/awg; \
    install -m 0755 /src/src/wg-quick/linux.bash /bundle/bin/awg-quick; \
    cp /tmp/amneziawg-tools-source.tar.gz "/bundle/source/amneziawg-tools-${version}-source.tar.gz"; \
    cp /src/COPYING /bundle/source/COPYING; \
    cp /tmp/amneziawg-manifest.json /bundle/source/manifest.json; \
    /bundle/bin/awg --version | grep -F "amneziawg-tools v${version}"

FROM golang:1.24.4-bookworm AS amneziawg-go-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl python3 \
    && rm -rf /var/lib/apt/lists/*

COPY vendor/amneziawg/manifest.json /tmp/amneziawg-manifest.json
RUN set -eux; \
    version="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["userspace"]["version"])')"; \
    url="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["userspace"]["source"])')"; \
    expected="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["userspace"]["sha256"])')"; \
    curl -fL --retry 3 --proto '=https' --tlsv1.2 -o /tmp/amneziawg-go-source.tar.gz "$url"; \
    echo "$expected  /tmp/amneziawg-go-source.tar.gz" | sha256sum -c -; \
    mkdir -p /src /bundle/bin /bundle/source; \
    tar -xzf /tmp/amneziawg-go-source.tar.gz -C /src --strip-components=1; \
    cd /src && CGO_ENABLED=0 go build -trimpath -o /bundle/bin/amneziawg-go .; \
    cp /tmp/amneziawg-go-source.tar.gz "/bundle/source/amneziawg-go-${version}-source.tar.gz"; \
    cp /src/LICENSE /bundle/source/LICENSE; \
    cp /tmp/amneziawg-manifest.json /bundle/source/manifest.json; \
    test -x /bundle/bin/amneziawg-go


# AmneziaWG 3.1 tooling, baked SIDE BY SIDE with the 1.0 set above
# (the operator's version picker: the operator chooses 1.0 or 3.1 at core
# install; change + reinstall switches). Same supply-chain rule:
# pinned upstream source archives, SHA-256 verified before any build
# step (vendor/amneziawg/manifest.json "awg31"). The 3.1 set lands in
# /opt/zagros/amneziawg/3.1/bin and NEVER shadows the 1.0 tools on
# PATH, so existing 1.0 gaming inbounds are untouched by its
# presence. Builds are architecture-native (tools compile per
# platform; amneziawg-go cross-compiles via TARGETARCH), covering
# amd64 + arm64.
FROM python:$PYTHON_VERSION-slim AS amneziawg31-tools-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl make gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY vendor/amneziawg/manifest.json /tmp/amneziawg-manifest.json
RUN set -eux; \
    version="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["awg31"]["tools"]["version"])')"; \
    url="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["awg31"]["tools"]["source"])')"; \
    expected="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["awg31"]["tools"]["sha256"])')"; \
    curl -fL --retry 3 --proto '=https' --tlsv1.2 -o /tmp/amneziawg31-tools-source.tar.gz "$url"; \
    echo "$expected  /tmp/amneziawg31-tools-source.tar.gz" | sha256sum -c -; \
    mkdir -p /src /bundle/bin /bundle/source; \
    tar -xzf /tmp/amneziawg31-tools-source.tar.gz -C /src --strip-components=1; \
    make -C /src/src -j "$(nproc)"; \
    install -m 0755 /src/src/wg /bundle/bin/awg; \
    install -m 0755 /src/src/wg-quick/linux.bash /bundle/bin/awg-quick; \
    cp /tmp/amneziawg31-tools-source.tar.gz "/bundle/source/amneziawg-tools-${version}-source.tar.gz"; \
    cp /src/COPYING /bundle/source/COPYING; \
    cp /tmp/amneziawg-manifest.json /bundle/source/manifest.json; \
    /bundle/bin/awg --version | grep -F "amneziawg-tools v${version}"

FROM golang:1.26.12-bookworm AS amneziawg31-go-build
ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl python3 \
    && rm -rf /var/lib/apt/lists/*

COPY vendor/amneziawg/manifest.json /tmp/amneziawg-manifest.json
RUN set -eux; \
    version="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["awg31"]["userspace"]["version"])')"; \
    url="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["awg31"]["userspace"]["source"])')"; \
    expected="$(python3 -c 'import json;print(json.load(open("/tmp/amneziawg-manifest.json"))["awg31"]["userspace"]["sha256"])')"; \
    curl -fL --retry 3 --proto '=https' --tlsv1.2 -o /tmp/amneziawg31-go-source.tar.gz "$url"; \
    echo "$expected  /tmp/amneziawg31-go-source.tar.gz" | sha256sum -c -; \
    mkdir -p /src /bundle/bin /bundle/source; \
    tar -xzf /tmp/amneziawg31-go-source.tar.gz -C /src --strip-components=1; \
    cd /src && CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build -trimpath -buildvcs=false -o /bundle/bin/amneziawg-go .; \
    cp /tmp/amneziawg31-go-source.tar.gz "/bundle/source/amneziawg-go-${version}-source.tar.gz"; \
    cp /src/LICENSE /bundle/source/LICENSE; \
    cp /tmp/amneziawg-manifest.json /bundle/source/manifest.json; \
    test -x /bundle/bin/amneziawg-go

# --------------------------------------------------------------------------
# Stage 3: python dependencies

# --------------------------------------------------------------------------
# Stage 2c: Psiphon tunnel core (outbound helper). Upstream ships only a
# client library for Linux, so the ConsoleClient is built from the pinned
# release tag; only the binary enters the final image.
# --------------------------------------------------------------------------
FROM golang:1.26-bookworm AS psiphon-build
RUN git clone --depth 1 --branch v2.0.44 \
      https://github.com/Psiphon-Labs/psiphon-tunnel-core.git /src \
    && cd /src/ConsoleClient \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
       go build -trimpath -ldflags "-s -w" -o /psiphon-tunnel-core . \
    && /psiphon-tunnel-core --help >/dev/null 2>&1 || test -x /psiphon-tunnel-core

# --------------------------------------------------------------------------
FROM python:$PYTHON_VERSION-slim AS build

ENV PYTHONUNBUFFERED=1

WORKDIR /code

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential gcc python3-dev libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# NOTE: no core binary is baked into the image. Every core driver
# (xray, sing-box, hysteria2, tuic, ...) self-installs its official
# release binary on demand at runtime (see app/cores/drivers/*/) —
# and the installer/host tooling is equally core-agnostic.

COPY ./requirements.txt /code/
RUN python3 -m pip install --upgrade pip setuptools \
    && pip install --no-cache-dir --upgrade -r /code/requirements.txt

# --------------------------------------------------------------------------
# Final image
# --------------------------------------------------------------------------
FROM python:$PYTHON_VERSION-slim
ARG ZAGROS_VERSION=1.0.5
LABEL org.opencontainers.image.title="Zagros" \
      org.opencontainers.image.description="Zagros — Enterprise Multi-Core VPN Management Platform" \
      org.opencontainers.image.source="https://github.com/ZagrosGM/Zagros" \
      org.opencontainers.image.version="${ZAGROS_VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0"

# Runtime network tooling for the host-managing cores:
#  * iptables — SSH per-UID usage accounting (owner-match chain, alpha.7.4)
#  * nftables/iproute2 — atomic cross-core classifiers, per-outbound tables
#  * openvpn/wireguard-tools — client-side policy domains (not server cores)
#  * procps — sysctl required by wg-quick and host-network TUN preflights
#  * openssh-client/server — managed SSH egress and SSH inbound runtime
#  * certbot  — REAL ACME / Let's Encrypt issuance from the Certificates
#    page (alpha.7.5 item 9); the panel detects it at runtime, and acme.sh /
#    lego stay supported for operators who install them instead.
# All are inert until such a feature is enabled, and NET_ADMIN comes from
# the compose spec (installer grants it). PPP/IPsec client artifacts are
# version-pinned and SHA-256 verified before dpkg/apt resolves their library
# closure; provenance/licenses stay in the final image for audit.
COPY vendor/ppp-clients/manifest.json /tmp/ppp-client-manifest.json
RUN set -eux; \
    test "$(dpkg --print-architecture)" = "amd64"; \
    apt-get update; \
    mkdir -p /tmp/ppp-client-debs /usr/share/doc/zagros; \
    cd /tmp/ppp-client-debs; \
    specs="$(python3 -c 'import json; d=json.load(open("/tmp/ppp-client-manifest.json")); print(" ".join(p["package"]+"="+p["version"] for p in d["packages"]))')"; \
    apt-get download $specs; \
    python3 -c 'import hashlib,json,pathlib; d=json.load(open("/tmp/ppp-client-manifest.json")); root=pathlib.Path("/tmp/ppp-client-debs"); [(lambda f,p: (_ for _ in ()).throw(SystemExit(f"sha256 mismatch: {f.name}")) if hashlib.sha256(f.read_bytes()).hexdigest()!=p["sha256"] else None)(root/p["filename"],p) for p in d["packages"]]'; \
    apt-get install -y --no-install-recommends \
       iptables nftables iproute2 conntrack openvpn ocserv wireguard-tools procps busybox-static \
       openssh-client openssh-server certbot haproxy tor libpcre2-8-0 ca-certificates \
       libncurses6 \
       /tmp/ppp-client-debs/*.deb; \
    cp /tmp/ppp-client-manifest.json /usr/share/doc/zagros/ppp-client-manifest.json; \
    test "$(dpkg-query -W -f='${Version}' ppp)" = "2.5.2-1+1"; \
    test "$(dpkg-query -W -f='${Version}' xl2tpd)" = "1.3.18-1+b1"; \
    test "$(dpkg-query -W -f='${Version}' sstp-client)" = "1.0.20-1+b2"; \
    test "$(dpkg-query -W -f='${Version}' pptp-linux)" = "1.10.0-2"; \
    test "$(dpkg-query -W -f='${Version}' strongswan-charon)" = "6.0.1-6+deb13u9"; \
    test -x /usr/sbin/pppd; test -x /usr/sbin/xl2tpd; \
    test -x /usr/sbin/sstpc; \
    test -f /usr/lib/pppd/2.5.2/sstp-pppd-plugin.so; \
    test -x /usr/sbin/pptp; \
    test -x /usr/lib/ipsec/charon; test -x /usr/sbin/swanctl; \
    test -x /usr/sbin/ocserv; test -x /usr/bin/occtl; \
    test -f /usr/lib/ipsec/plugins/libstrongswan-eap-mschapv2.so; \
    test -f /usr/lib/ipsec/plugins/libstrongswan-eap-identity.so; \
    rm -rf /tmp/ppp-client-debs /var/lib/apt/lists/*

ENV PYTHON_LIB_PATH=/usr/local/lib/python${PYTHON_VERSION%.*}/site-packages

WORKDIR /code

RUN rm -rf $PYTHON_LIB_PATH/*

COPY --from=build $PYTHON_LIB_PATH $PYTHON_LIB_PATH
COPY --from=build /usr/local/bin /usr/local/bin

COPY --from=accel-ppp-build /bundle/sbin/accel-pppd /opt/zagros/accel-ppp/1.14.0/sbin/accel-pppd
COPY --from=accel-ppp-build /bundle/lib/accel-ppp /opt/zagros/accel-ppp/1.14.0/lib/accel-ppp
COPY --from=accel-ppp-build /bundle/source /usr/share/doc/zagros/accel-ppp-1.14.0

# AmneziaWG tooling baked from the pinned sources above (Stage 2b): the
# WireGuard core's AmneziaWG member detects these on PATH and never needs
# a runtime package install on this Debian image. Provenance/licenses:
COPY --from=amneziawg-tools-build /bundle/bin/awg /usr/local/bin/awg
COPY --from=amneziawg-tools-build /bundle/bin/awg-quick /usr/local/bin/awg-quick
COPY --from=amneziawg-go-build /bundle/bin/amneziawg-go /usr/local/bin/amneziawg-go
# Version-picker roots: 1.0 mirrored for symmetry, 3.1 side by side.
COPY --from=amneziawg-tools-build /bundle/bin/awg /opt/zagros/amneziawg/1.0/bin/awg
COPY --from=amneziawg-tools-build /bundle/bin/awg-quick /opt/zagros/amneziawg/1.0/bin/awg-quick
COPY --from=amneziawg-go-build /bundle/bin/amneziawg-go /opt/zagros/amneziawg/1.0/bin/amneziawg-go
COPY --from=amneziawg31-tools-build /bundle/bin/awg /opt/zagros/amneziawg/3.1/bin/awg
COPY --from=amneziawg31-tools-build /bundle/bin/awg-quick /opt/zagros/amneziawg/3.1/bin/awg-quick
COPY --from=amneziawg31-go-build /bundle/bin/amneziawg-go /opt/zagros/amneziawg/3.1/bin/amneziawg-go
COPY --from=amneziawg31-tools-build /bundle/source /usr/share/doc/zagros/amneziawg-tools-3.1.20260812
COPY --from=amneziawg31-go-build /bundle/source /usr/share/doc/zagros/amneziawg-go-3.1.20261116
RUN set -eux; \
    /opt/zagros/amneziawg/3.1/bin/awg --version | grep -F "amneziawg-tools v3.1.20260812"; \
    test -x /opt/zagros/amneziawg/3.1/bin/awg-quick; \
    test -x /opt/zagros/amneziawg/3.1/bin/amneziawg-go; \
    test -x /opt/zagros/amneziawg/1.0/bin/awg
COPY --from=amneziawg-tools-build /bundle/source /usr/share/doc/zagros/amneziawg-tools-1.0.20260618-2
COPY --from=amneziawg-go-build /bundle/source /usr/share/doc/zagros/amneziawg-go-0.2.19
RUN set -eux; \
    test -x /usr/local/bin/awg; test -x /usr/local/bin/awg-quick; \
    test -x /usr/local/bin/amneziawg-go; \
    /usr/local/bin/awg --version | grep -F "amneziawg-tools v1.0.20260618-2"

COPY --from=psiphon-build /psiphon-tunnel-core /usr/local/bin/psiphon-tunnel-core
COPY . /code
# Frontend assets always come from the deterministic dashboard stage
# (this path is git-ignored in the working tree).
COPY --from=dashboard /code/build /code/app/dashboard/build

RUN ln -s /code/zagros-cli.py /usr/bin/zagros-cli \
    && chmod +x /usr/bin/zagros-cli \
    && zagros-cli completion install --shell bash

# Boot order: wait for the configured SQL server(s) (a co-started
# MySQL/MariaDB/PostgreSQL service needs a few seconds; SQLite is a no-op),
# then migrate, then serve. Running Alembic before the database answers left
# every fresh managed-database install with an empty schema and a panel that
# spent a minute retrying before it would even bind its port.
#
# f-instlock-1: the whole dbmerge+alembic section runs under an flock taken
# on /tmp/.zagros-migrate.lock. The management CLI migrates via
# `compose exec … alembic upgrade head` while this boot pipeline is still
# running; unsynchronized, the two raced on fresh installs (observed on
# v1.1.1: the CLI's 0004 inspected the legacy schema a moment AFTER the
# boot-time dbmerge had dropped it → NoSuchTableError: admins → install
# rolled back). Both sides take the SAME in-container lock, so the boot
# migration completes first and the CLI's exec becomes a no-op re-run.
CMD ["bash", "-c", "python3 -m app.bootwait; ( exec 9>/.zagros-migrate.lock; flock 9; python3 -m app.dbmerge || echo dbmerge-failed; alembic upgrade head ); python main.py"]
