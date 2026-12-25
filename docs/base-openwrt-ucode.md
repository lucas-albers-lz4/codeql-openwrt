# Run a pinned ucode scan

In GitHub Actions, select **Pinned OpenWrt released ucode scan** and choose
**Run workflow** on `main`. The default is `base-25-12`, the stable base
source pilot. Use `platform-25-12` for `cli`, `provision`, and `unetmsg`,
`network-25-12` for the network slice, or `exporter-25-12` for the
packages-feed Prometheus exporter and selected collectors. Select `base`
to reproduce the original base pin. See the
[workflow](../.github/workflows/base-openwrt-ucode.yml) for all profile
options and their source manifests.

For the `base-25-12` profile, enable **Include the ubus call syntax
inventory** to retain `out/ubus-inventory.json` with the usual scan
artifacts. The report lists direct `ubus.call` and `model.ubus.call`
sites by staged path and source location. It includes the query,
source profile, oracle, producer and CLI identities.

## Read the run artifacts

Open `base-openwrt-ucode-<run>-<attempt>` for `base` and `base-25-12`, or
`packages-openwrt-ucode-<run>-<attempt>` for other profiles.

| File | What to check |
| --- | --- |
| `preflight.json` | Consumer revision, source commit and tree, source manifest digest and release lock digest. |
| `out/coverage-base-openwrt.json` or `out/coverage-packages-openwrt.json` | Selected and excluded inputs, each installed-shaped path, its actual route and extraction accounting. OpenWrt tree profiles use the first filename. LuCI and packages-feed profiles use the second. |
| `producer-run/receipt.json` | Producer release, staged-file hashes, successful-file identities, extraction errors and command timings. |
| `producer-run/output/resolved-suite.json` and `producer-run/output/default-suite.sarif` | The queries CodeQL resolved and the results available for triage. |

For a downloaded `base-25-12` artifact, run this from the unpacked
directory to review the coverage summary.

```sh
jq '{
  selected: (.selected | length),
  excluded: (.excluded | length),
  extracted_once: ([.selected[] | select(.successful_count == 1)] | length),
  extraction_errors: ([.selected[].extraction_error_count] | add // 0),
  inconclusive: [.selected[] | select(.route.status == "inconclusive") |
                 {path: .proposed_installed_path, reason: .route.inconclusive_reason}],
  results: .sarif.result_count
}' out/coverage-base-openwrt.json
```

The [rc.3 base run with the opt-in inventory](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/51834021208)
reported 45 selected files extracted once each, four exclusions, zero
errors, an empty inconclusive list and zero SARIF results. The optional
`out/ubus-inventory.json` contained 36 source sites. Read the resolved
suite to see the scope of the SARIF result.

A successful job verifies the declared stage, routes and extracted-file
identities. An empty SARIF result array means the resolved rules emitted
zero results on that stage. Check for `inconclusive` rows before describing
coverage. For example, the exporter run extracted `metrics.uc` on its
markup route and recorded `markup_not_modeled`.
[Exporter run](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/48168925808)

If the scan fails, start with the failed step in the job log. The workflow
attempts to upload files written before the failure. Treat a partial
artifact as diagnostic evidence and use a successful scan for triage.

## Base profile

The source manifest selects 51 files and records one exclusion at OpenWrt
commit `1887aaf81978cca4972659635b80b5ce4c227eb5`. The manifest records Git
blob IDs, hashes, staging destinations and expected routes. Its Wi-Fi
projection assumes `CONFIG_WIFI_SCRIPTS_UCODE=y` and excludes the competing
shell path. The job stages pinned source bytes at installed-path-shaped
destinations and verifies the exact extracted file identities. The result
covers the declared source profile. Built package bytes and runtime behavior
are outside this profile.

## OpenWrt 25.12 base profile

Select `base-25-12` to combine the reviewed `platform-25-12`,
`network-25-12`, and `wifi-25-12` manifests with four additional
package-owned sources at commit
`3ba977cd0d0f2e1e0ae835c467bbc6f7f8f7b9c5` (tree
`3a310d4ffeaafad808c3cadbd27583454e1feaf4`). The composition stages 45
selected Git blobs and records four exclusions: 19 platform, five network,
17 Wi-Fi, and four additional package sources; one, two, and one exclusions
respectively. The additional sources are `fw_loadenv`, `mdns.uc`, `unet.uc`,
and `pkgen`. Their package-selection assumptions are recorded in the extra
source manifest. `pkgen` is a script package separate from the
`ucode-mod-pkgen` module; this source profile does not assert package
selection in a built image. The job verifies staged Git bytes and extractor
accounting; it does not verify built package bytes or a target image.

The legacy `base` and `base-dec06` mappings each select the same 51 installed
destinations and exclude the competing shell Wi-Fi path. The 25.12 profile
maps 45 of those destinations and adds none. These six legacy destinations
are outside `base-25-12`:

| Legacy destination | Owner |
| --- | --- |
| `lib/netifd/proto-ucode.uc` | `netifd` |
| `lib/netifd/proto.uc` | `netifd` |
| `lib/netifd/proto/wireguard.uc` | `wireguard-tools` |
| `lib/netifd/wireless-macaddr.uc` | `wifi-scripts` |
| `usr/bin/base64decode.uc` | ipq806x target base-files overlay |
| `usr/libexec/duid-generate` | `base-files` |

`base` remains pinned to `1887aaf81978cca4972659635b80b5ce4c227eb5`, and
`base-dec06` remains pinned to `60ec95f791f326cd8b0d011ed4e7b324e9f3a07b`.
Use `base-25-12` when the intended scan is the reviewed 25.12 component
union; do not treat these source projections as complete base-system scans.

The job uses the immutable released producer and CodeQL from
[`r3-release-lock.json`](r3-release-lock.json). The separate
[R3 handoff guide](r3-released-ucode-handoff.md) shows how to run the
historical positive and fixed controls and inspect their SARIF. See
[issue #56](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/56)
for the pilot acceptance criteria.

Select `mwan3-uvol` to scan the separate packages-feed profile. It
projects six source files from packages feed commit
`07e0d16305d2b5903b37ad7913e33e18795f81a4` to the destinations
in the reviewed recipes. The extensionless `mwan3` rpcd backend uses
the rpcd raw route. The `uvol` executable uses the shebang route. Four
`uvol` modules use the extension route. The shell script at
`usr/sbin/mwan3` belongs to a different language and is outside the
profile. Retrieve the `packages-openwrt-ucode-<run>-<attempt>`
artifact for the package source scan. See [issue #289](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/289).

Select `adblock-snort` for two plain `adblock-fast` sources and
three `snort3` markup sources at the same packages feed pin. The
manifest excludes three test mocks. The scan stages original Git bytes.
The package recipe rewrites the version in `adblock-fast.uc`.
Markup extraction and model support are reported separately, with
`markup_not_modeled` retained for these three routes.

Select `librespeed-uneighbord` for two executable shebang sources and
the Librespeed rpcd backend, which takes the raw rpcd route at its staged path.
The sources are pinned Git bytes. The Librespeed package recipe substitutes
its version into the aggregator during installation.
