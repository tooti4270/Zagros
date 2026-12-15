# Vendored sing-box — provenance (self-built, panel-pinned)

Zagros' supply-chain rule (§1 L3) is that a core binary is installed only
with a SHA-256 pin. No official sing-box release ships the
`with_v2ray_api` build tag, so per-user traffic accounting is impossible
on upstream binaries — Zagros vendors its own build of the SAME upstream
tag, compiled with that tag's own release tag-list plus
`with_v2ray_api`. The 1.14 line (Snell v5) is served from the panel
itself, exactly like the NAIVE-track Xray
(`app/cores/assets/xray-naive/MANIFEST.md`): the exact bytes live here
and every install verifies the SHA-256 pin in
`app/cores/drivers/singbox/vendor_track.py` fail-closed before the
binary is placed. The older vendored 1.12.4 (rollback) installs from
the ZagrosGM `vendor-singbox-1.12.4` release, sha256sums-verified the
same way. Nothing here was pushed to GitHub by this item.

## What these binaries are

Upstream **SagerNet/sing-box v1.14.8** (commit
`b5576563db0e9cd475f2140d40c269e99dab0085`), unmodified source,
built statically for linux/amd64 and linux/arm64.

| Fact | Pin |
| --- | --- |
| Upstream repo / tag | `SagerNet/sing-box` @ `v1.14.8` (`b5576563db0e9cd475f2140d40c269e99dab0085`) |
| Go toolchain | `go1.26.12 linux/amd64` (tarball SHA-256 `625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f`; go.mod declares `go 1.26.0`) |
| Build tags | `release/DEFAULT_BUILD_TAGS_OTHERS` of the tag + `with_v2ray_api`: `with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_v2ray_api` |
| Build flags | `CGO_ENABLED=0 GOOS=linux GOARCH=<arch> go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -checklinkname=0 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -X github.com/sagernet/sing-box/constant.Version=v1.14.8" -tags "<tags above>" ./cmd/sing-box` (ldflags mirror upstream `release/LDFLAGS`) |
| Version identity | `sing-box version v1.14.8`, tags line ends `…,with_v2ray_api` |

SHA-256 of the shipped binaries (the installer pin — kept in agreement
with `VENDOR_BINARY_SHA256` in
`app/cores/drivers/singbox/vendor_track.py` by
`tests/cores/test_singbox_vendor.py`):

```
f52733e44fff94280fcb16f4105487dacadeef1d0c7039edc40ee21e2589bfb9  sing-box-1.14.8-linux-amd64
445e001cc0fd8d5afac81635dc72d48893c4b3fad45fac67de580d7a84fab5cb  sing-box-1.14.8-linux-arm64
```

Sizes: `sing-box-1.14.8-linux-amd64` = 81,625,214 bytes;
`sing-box-1.14.8-linux-arm64` = 76,152,958 bytes.

## Rebuild recipe (reproducibility)

```bash
git clone --depth 1 --branch v1.14.8 https://github.com/SagerNet/sing-box
cd sing-box
git rev-parse HEAD   # must equal b5576563db0e9cd475f2140d40c269e99dab0085
TAGS="$(tr -d '[:space:]' < release/DEFAULT_BUILD_TAGS_OTHERS),with_v2ray_api"
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -checklinkname=0 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -X github.com/sagernet/sing-box/constant.Version=v1.14.8" \
    -tags "$TAGS" -o "sing-box-1.14.8-linux-$arch" ./cmd/sing-box
done
sha256sum sing-box-1.14.8-linux-*   # must equal the pins above
```

Note: `-checklinkname=0` (upstream `release/LDFLAGS`) is required —
without it the link fails on `service/oomkiller`'s linkname into
`encoding/json` internals. The same build is what
`.github/workflows/vendor-singbox.yml` produces as release assets when
run with version `1.14.8`; the panel-pinned copy exists so installs
never depend on that workflow having been run.
