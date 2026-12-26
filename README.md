# codeql-openwrt

A **manual CI pilot** for scanning selected OpenWrt 25.12, LuCI and
packages-feed ucode with a pinned CodeQL release. It gives maintainers
SARIF findings alongside a record of the exact files, routes and rules
behind each run.

## Why we built it

OpenWrt package recipes and build settings determine where source files
appear in an installed tree. A useful scan needs to show which inputs it
analyzed, especially when a package uses extensionless scripts or LuCI
templates. This repository defines reviewed source profiles, stages the
inputs, verifies the analyzer and retains the evidence. The companion
repository supplies the ucode extractor and query packs.
[codeql-ucode](https://github.com/lucas-albers-lz4/codeql-ucode)

## Run the 25.12 base scan

Open **Actions → Pinned OpenWrt released ucode scan**, choose **Run
workflow** on `main`, and select `base-25-12`. If you have permission
to dispatch workflows in this repository, you can also use GitHub CLI.

```sh
gh workflow run base-openwrt-ucode.yml \
  --repo lucas-albers-lz4/codeql-openwrt \
  --ref main \
  -f profile=base-25-12
```

The base profile selects **45 source files** and records four exclusions
at a pinned OpenWrt revision. The Linux job verifies the immutable
producer bundle and CLI, stages the reviewed Git blobs at installed-path
destinations, and checks exact extraction identities. The linked run
uses the immutable `v0.1.0-rc.3` bundle and CodeQL 2.27.7. Check the
release lock for the active pin before dispatching. The workflow also offers
component, LuCI and packages-feed profiles.
[Operator guide](docs/base-openwrt-ucode.md) ·
[Base profile](docs/openwrt-base-25-12-source-profile.json) ·
[Release lock](docs/r3-release-lock.json) ·
[Verified base run](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/50657740628)

## Read the results

For `base-25-12`, open the `base-openwrt-ucode-<run>-<attempt>`
artifact in the run summary.

| File | What it tells you |
| --- | --- |
| `preflight.json` | Which consumer commit, source tree and release lock the run used. |
| `out/coverage-base-openwrt.json` | Which files were selected or excluded, their staged paths, and how they were routed and extracted. |
| `producer-run/receipt.json` | Which producer release and CLI ran, exact file hashes, extraction errors and timings. |
| `producer-run/output/resolved-suite.json` | Which queries ran. |
| `producer-run/output/default-suite.sarif` | Which results to review at their reported source locations. |

Use the coverage report and resolved suite alongside SARIF. A clean result
means the enabled rules returned zero alerts on that profile. Some
successfully parsed templates have an inconclusive markup analysis
disposition.

## What has been verified

- **Pinned source scan.** The hosted base run matched all 45 expected
  file identities with zero extraction errors. It covered the reviewed
  source projection. [Base scan](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/50657740628)
- **Installed package bytes.** The separate `native-25-12` workflow
  verified four OpenWrt 25.12.6 APKs against signed feed indexes and
  matched 37 exact extraction identities. [Package workflow](.github/workflows/installed-byte-manual.yml) ·
  [Native APK run](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/50658054336)
- **Detection regression.** The released suite reports one alert on the
  historical positive and zero on the fixed revision. [Run the controls](docs/r3-released-ucode-handoff.md) ·
  [Verified control run](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/50657743431)

The pilot uses reviewed pins and manual scans. The scope of each run
depends on its source profile, package inputs and resolved rules.
Automatic scans of new upstream revisions remain deferred.
[Automation status](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/272)

## Review and contribute

To report an extraction or coverage gap, include the run link, profile,
source commit, staged path and expected result. The interchange contract
and policy evidence document the wider analysis work.
[Interchange contract](docs/pack-contract.md) ·
[Pinned corpus](corpus/lock.json) ·
[Policy evidence](policy/README.md) ·
[Analysis reports](reports/) ·
[Handler effects](reports/handler_effects.md) ·
[Issues](https://github.com/lucas-albers-lz4/codeql-openwrt/issues)
