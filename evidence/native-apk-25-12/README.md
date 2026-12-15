# OpenWrt 25.12 native package inputs

The **Pinned OpenWrt package-byte checks** workflow offers `native-25-12`.
It verifies and unpacks four official OpenWrt 25.12.6 APKs, then
runs the immutable producer and CodeQL pinned in the release lock. Both
feeds may update under their numbered release URLs. The copies here
retain the exact archives and signed indexes for reproducible checks.

The fixture lock records the archive, index, public release key and
source-derived oracle digests. A native `apk fetch` from each verified
index binds the archive to its expected package entry. This test stages
regular APK member bytes and performs no installation. The APK reader
is built from upstream apk-tools 3.0.5 at
`b5a31c0d865342ad80be10d68f1bb3d3ad9b0866`.

The key is `apk/openwrt-25.12.pem` from the OpenWrt keyring revision
`f0670054fd3aa9616bcd8d0d0357a1a15c65b758`. The release feeds and their raw
archive digests are listed in [lock.json](lock.json). The preflight used
both an empty keyring and a substituted archive to check rejection.

| Fixture | Regular members | Extraction successes | Markup inconclusive |
| --- | ---: | ---: | ---: |
| `luci-base` | 79 | 18 | 8 |
| `wifi-scripts` | 32 | 17 | 0 |
| `luci-app-adblock-fast` | 10 | 1 | 0 |
| `luci-mod-status` | 34 | 1 | 1 |

The adblock APK supplies the extensionless `usr/share/rpcd/ucode/luci.adblock-fast`
backend. The status APK supplies `usr/share/ucode/luci/template/admin_status/index.ut`.
Their archive names were also present in the older signed LuCI index. Native
fetch rejected the current archive bytes against that index. Both accepted
fixtures use their own matching retained index.

On a successful run, review the `result.json` summary, producer receipts,
routing JSON and SARIF in the `native-apk-25-12-*` artifact. This covers
the pinned package members and resolved suite. The source-only dispatch
continues to use its own pinned Git profiles.

The [R3 handoff guide](../../docs/r3-released-ucode-handoff.md) shows where
to run and read the historical positive/fix check and frozen source scan.
The forced-IPK Wi-Fi, packages-feed, and cb87 LuCI workflows
keep their offline contracts and previous evidence. Their former live
experiments specifically forced IPK output from a 25.12 source pin.
The standalone issue #173 inventory and build workflows are historical
experiments. Their forced-IPK results are outside 25.12 release
qualification, which uses this native gate.
[First hosted native run](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/49472959832)
