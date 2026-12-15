# NAIVE-track Xray core — provenance (self-built, pinned)

Zagros' supply-chain rule (§1 L3) is that a core binary is installed only
with a SHA-256 pin. Stock XTLS Xray has no NaiveProxy server, and the
patched build exists nowhere as a publisher release (see
`cores-wt/NAIVE-BLOCKER.md` in the programme workspace). the operator's explicit
decision (10 Dec 2026): **Zagros self-builds the patched core as its own
pinned build.** This directory is that build's artifact + provenance; the
pin below is what the installer verifies, fail-closed, before the binary
is ever executed.

## What this binary is

Upstream **XTLS/Xray-core v26.11.9** (commit
`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`) + the vpn-ui fork's patch set
`pw-panel-core.patch` (adds `proxy/naive` + `transport/internet/naive`
with in-core masquerade, AnyTLS/TUIC, the Shadowsocks per-user cipher
fallback and the speed/IP limiter), built statically
(`CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -buildid="`)
with the version-identity stamp below. It is a **separate install track**
of the Xray core — never a silent replacement for stock XTLS builds:
while any `naive` inbound exists, the install path refuses stock builds
(see `app/cores/drivers/xray/driver.py::_install_xray`).

| Fact | Pin |
| --- | --- |
| Upstream repo / tag | `XTLS/Xray-core` @ `v26.11.9` (`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`) |
| Patch file | `pw-panel-core.patch` (13,511 lines, from the vpn-ui fork's `build/core/`) |
| Patch SHA-256 | `67f4a4032900ec71a8815048f5cc380298f34318b41abd58c8495810eeb7cfb3` |
| Go toolchain | `go1.27.5 linux/amd64` (tarball SHA-256 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`) |
| Track version (picker/install identity) | `26.11.9-naive.1` |
| Binary version stamp (`xray version`) | `Xray 26.11.9 (Xray, Penetrates Everything.) zagros-naive-26.11.9-1 (go1.27.5 linux/amd64)` — the `zagros-naive-…` token distinguishes it from stock `Custom` builds |
| Build flags | `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X github.com/xtls/xray-core/core.build=zagros-naive-26.11.9-1" ./main` |

SHA-256 of the shipped binaries (the installer pin — kept in agreement
with `NAIVE_BINARY_SHA256` in `app/cores/drivers/xray/naive_track.py` by
`tests/cores/test_naive_track.py`):

```
a7ef410c0e0f7dc0c044fd8a2dad7030bcd36b39ec6e4ce997fc11eac2dad448  xray-linux-amd64
```

Sizes: `xray-linux-amd64` = 33,202,300 bytes.

## Rebuild recipe (reproducibility)

```bash
git clone --depth 1 --branch v26.11.9 https://github.com/XTLS/Xray-core
cd Xray-core
sha256sum pw-panel-core.patch   # must equal the patch pin above
git apply pw-panel-core.patch
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local \
  go build -trimpath -buildvcs=false \
  -ldflags "-s -w -buildid= -X github.com/xtls/xray-core/core.build=zagros-naive-26.11.9-1" \
  -o xray-linux-amd64 ./main
```

Go module downloads come from the public Go module proxy; the toolchain
itself is the pinned go1.27.5 above. A rebuild from the same pins is the
same source and flags; byte-identity across Go point releases is not
claimed — the pin in this manifest is the artifact of record, and the
installer verifies the artifact, not the recipe.

## Distribution

Panel-local installs copy the verified asset. The binary is also served
by the panel itself over the token-gated route
`GET /node-bootstrap/{token}/xray-naive` (same live-registration-token
rule as the node-onboarding assets: unknown/expired/burned = 404), and a
node-side install may instead be pointed at any URL via the
`naive_asset_url` core setting — the download is verified against the
same SHA-256 pin before install, fail-closed.
