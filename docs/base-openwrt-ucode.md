# Base OpenWrt ucode scan

In GitHub Actions, select **Pinned OpenWrt released ucode scan**, then **Run
workflow** on `main` with the default `base` profile.
Retrieve the `base-openwrt-ucode-<run>-<attempt>`
artifact for the selected and excluded source file identities, staged file
accounting, extractor diagnostics, SARIF, and phase timings. Use the SARIF
results for triage. A clean scan has no results from the resolved suite on
this profile.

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
