# Base OpenWrt ucode scan

In GitHub Actions, select **Base OpenWrt released ucode scan**, then **Run
workflow** on `main`. Retrieve the `base-openwrt-ucode-<run>-<attempt>`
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
