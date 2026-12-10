# Run a pinned ucode scan

In GitHub Actions, select **Pinned OpenWrt released ucode scan**, choose
**Run workflow** on `main`, and select a profile. Start with `base` for
the pinned base OpenWrt sources. Use `platform-25-12` for the `cli`,
`provision`, and `unetmsg` packages, `network-25-12` for the maintained
network slice, or `exporter-25-12` for the packages-feed Prometheus
exporter and selected collectors. See the
[workflow](../.github/workflows/base-openwrt-ucode.yml) for all profile
options and their source manifests.

## Read the run artifacts

Open `base-openwrt-ucode-<run>-<attempt>` for `base` or
`packages-openwrt-ucode-<run>-<attempt>` for any other profile.

| File | What to check |
| --- | --- |
| `preflight.json` | Consumer revision, source commit and tree, source manifest digest and release lock digest. |
| `out/coverage-base-openwrt.json` or `out/coverage-packages-openwrt.json` | Selected and excluded inputs, each installed-shaped path, its actual route and extraction accounting. OpenWrt tree profiles use the first filename. LuCI and packages-feed profiles use the second. |
| `producer-run/receipt.json` | Producer release, staged-file hashes, successful-file identities, extraction errors and command timings. |
| `producer-run/output/resolved-suite.json` and `producer-run/output/default-suite.sarif` | The queries CodeQL resolved and the results available for triage. |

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

The job uses the immutable released producer and CodeQL from
[`r3-release-lock.json`](r3-release-lock.json). The separate historical R3
regression checks the positive and fixed controls. See [issue #56](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/56)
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
