# OpenWrt target.mk source-policy review for #272

The scheduled [OpenWrt scan 46505446139](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/46505446139)
stopped before CodeQL on `include/target.mk`. Discovery selected source
`1887aaf81978cca4972659635b80b5ce4c227eb5` (tree
`06d148f650b642b4620218906d6a87099139100c`) and first-parent
control `2e0be1910d781f2ac62bc036595a208556b882c1` (tree
`dab8b8d66429fe8d12a6d98b4fa7c7eb221ef9e4`). The frozen v0.6
OpenWrt policy pin is `bce40f6a15c273778061e8fceced7b9e0f58d99b`.

Full upstream bytes at the policy pin and source commit were fetched from
GitHub's contents API. Local `git hash-object --stdin` and SHA-256 checks
matched the API Git blobs. The control has the same bytes as the source.
All three entries are ordinary `100644` blobs.

| Identity | Policy pin | Source and control |
| --- | --- | --- |
| Git blob | `c17c56d4ac87df8af27ed001bdd4af2f0bbfea0f` | `d801e5d7cd99ba4eb8d9b9e3f37804c030b56239` |
| SHA-256 | `c315a1479787835b412939d7eedc04a73f7ae0a884771952caf6559d6dd8d2f8` | `43495f2616aaacfe694bb867911842cd697ca16e65542b5f86ab1de94b1bc2b8` |
| Size | 12,428 bytes | 12,436 bytes |

The entire diff adds `ustp` to `DEFAULT_PACKAGES.router` after
`ppp-mod-pppoe`. Upstream commit
[`5e8616ee624fd4a5b9aca33353eb04efaf101f36`](https://github.com/openwrt/openwrt/commit/5e8616ee624fd4a5b9aca33353eb04efaf101f36)
also changes `package/base-files/files/bin/config_generate` to configure
RSTP when `/sbin/ustpd` exists. This changes default router package and
runtime configuration behavior. The source-staged ucode inventory at both
discovery endpoints had 51 selected, one excluded, zero unreviewed and zero
missing baseline paths; that inventory does not establish the bytes of a
built image or whether `ustp` was installed.

Decision: admit only the exact old/new `include/target.mk` Git entry
transition for the frozen source-staged policy. Preserve the independent
source-path, routing and extraction checks. Any further recipe change,
deletion, mode/type difference, or other unreviewed build input still fails
closed. The mutation controls in `tools/test_event_corpus_manifest.py` and
`tools/test_canonical_source_preflight.py` exercise those distinctions.
This review does not claim an installed-image or runtime result.
