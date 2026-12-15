# Node onboarding assets — provenance

Everything the panel serves from the token-scoped bootstrap routes
(`GET /node-bootstrap/{token}/…`) lives here, so a node installed with
the panel's generated command fetches **nothing from upstream**: the
stock upstream agent (0.3.7) rejects this fork's query-bearing signed
calls (§1 L2 signature scope) with 401, so the generated install path
must deliver this fork's own agent build.

| File | Source | Pinned at |
| --- | --- | --- |
| `zagros-node-source.tar.gz` | this fork's `zagros-node` tree (local checkout `node-work`, branch `feat/closure-awg`) | commit `4dec670a42ac17909f75ed510fd7991ad9d82941` |
| `install-node.sh` | this fork's `zagros-scripts` tree (local checkout `scripts`, branch `feat/closure-awg`) | commit `885b7d9` |
| `zagros-node` (host CLI) | same `zagros-scripts` tree | commit `0a1a287` |
| `zagros-ssh-accounting-agent` | same `zagros-scripts` tree | commit `0a1a287` |
| `zagros-node-image.tar.gz` | **prebuilt** `docker save \| gzip -1` of `zagros-node:4dec670` built from the pinned source tarball above (114 MB; image id `sha256:8aeac9b8…`) | commit `4dec670` |

SHA-256:

```
169668d8dd777ad00d40dd1844ecf0e132afd2f695eea6a86d9132c28478f9cb  install-node.sh
357cf726aaed49d9658a8ae26fe209fbd6bca63bf4ece65a82cbc54f4eb0b0f2  zagros-node
0ac2aa4dde660e78bef8a8642c448f148bfab4700a5b7ac9e2f73e86e281471b  zagros-node-source.tar.gz
5fac4f816a8b7ca738e96ae937bb5f8934dc35625f6699f6c0d2f7e1e187f58a  zagros-ssh-accounting-agent
166c181f945a0ca5119225338a407cb2cbcc10772744f3899c2e7d93801bbb79  zagros-node-image.tar.gz
```

The agent image built from the source tarball is tagged
`zagros-node:4dec670` — the pin is the commit, never a floating tag.
That pin carries the AWG-capable WireGuard driver and bakes the pinned
AmneziaWG tooling (amneziawg-tools 1.0.20260618-2 + amneziawg-go
0.2.19, SHA-256-verified) into the node image, so AmneziaWG inbounds
can be pushed to remote nodes and survive node image rebuilds. It also
bakes the AmneziaWG 3.1 set (tools 3.1.20260812 + go 3.1.20261116)
side by side in /opt/zagros/amneziawg/3.1/bin and mirrors the
1.0/3.1 version-picker driver: node sync pins the master's generation
and the node switches tooling on receipt, accounts/keys preserved. It also
carries the strongSwan IPsec family driver (IKEv2 + GRE) in the node
allowlist and bakes the pinned strongSwan 6.0.1-6+deb13u9 packages
(charon, swanctl, EAP plugins; vendor/strongswan-manifest.json in the
node tree), so IKEv2/GRE inbounds can run on nodes too.

Regenerate the source tarball after advancing the agent pin:

```bash
git -C <zagros-node checkout> archive <NEW-COMMIT> | gzip -n \
  > app/nodes/assets/zagros-node-source.tar.gz
```

then update the table + hashes above and `NODE_AGENT_IMAGE` /
`NODE_AGENT_COMMIT` in `app/nodes/service.py` in the same commit
(`tests/test_node_onboarding.py` checks the three agree).

## Prebuilt image (fast one-command node add)

The generated command loads the prebuilt image instead of compiling on
the node: panel serves `zagros-node-image.tar.gz` at
`/node-bootstrap/{token}/agent-image.tar.gz` (live-token rule, streamed),
the installer SHA-256-verifies it against `NODE_AGENT_IMAGE_SHA256` in
`app/nodes/service.py`, `docker load`s it, and only falls back to
building the pinned source if download/verify/load fails. Rebuild after
advancing the agent pin:

```bash
tar -xzf zagros-node-source.tar.gz -C /tmp/node-tree
docker build --network=host -t zagros-node:<short> /tmp/node-tree
docker save zagros-node:<short> | gzip -1 > zagros-node-image.tar.gz
sha256sum zagros-node-image.tar.gz   # -> NODE_AGENT_IMAGE_SHA256 + above
```
