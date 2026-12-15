# Historical luci-base IPK byte experiment

This historical experiment used fixed OpenWrt, LuCI, and packages-feed
commits and an x86/64 build root. It compared two pinned Git blobs against
prepared files, package staging files and IPK members.
[Successful build](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/45513606386)

`installed-byte-manual.yml` now runs the supported 25.12 native APK gate.
The IPK build scripts remain as historical evidence and their offline tests
still run in the workflow contract.
[Native APK inputs](../../evidence/native-apk-25-12/README.md)

The pinned OpenWrt `scripts/ipkg-build` emits a gzip-compressed outer tar,
with `debian-binary`, `data.tar.gz` and `control.tar.gz`. The comparator reads
that format, retains the exact IPK in the artifact, checks selected members
against source, prepared and package staging bytes, and records
Package/Version/Architecture from the control file. Host tools and the
cross-toolchain are built explicitly before the package target. The PASS
receipt is written after source, feed, config and package-stage checks.

Manual run `45503598387` completed host tools and toolchain, then failed in
the original `make -n` target probe before the intended package build. The
pinned OpenWrt top-level recipe uses recursive `+` make, which executes under
`-n`; that probe reached a dependency and hid its underlying error. This
revision removes the probe and retains one verbose serial package build.
The failed run has no IPK or installed-byte comparison result.

The script intentionally stops on unexpected resolution or multiplicity. The
version value reproduces the pinned `luci.mk` non-translation `findrev` rule;
the byte comparison checks it against the actual output, but it is not an
independent assertion of the build system's internal variables.

Local lightweight checks: `bash -n tools/installed-byte/run.sh`,
`python3 -m unittest discover -s tools/installed-byte -p 'test_*.py' -v`,
and `actionlint .github/workflows/installed-byte-manual.yml`. These are
contract checks only, not build or installed-byte evidence.
