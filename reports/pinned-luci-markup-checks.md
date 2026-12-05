# Named checks for the pinned LuCI markup profile

The [released Linux scan](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/47292224127)
extracted all 25 markup files from LuCI
`2969beb51d64bef71ac17351c8393c099f37082c` without extraction errors.
The immutable release recorded model coverage as inconclusive for all
25. The local checks below used CodeQL 2.27.6 and the producer candidate
reviewed in [PR #198](https://github.com/lucas-albers-lz4/codeql-ucode/pull/198).

| Named check | Observed result |
| --- | --- |
| Direct include lookup | 33 calls across 16 files. The candidate returned 30 calls resolved to four distinct paths, two computed theme calls and one conditional Lua fallback. Nine files had no direct include. |
| Expression syntax | All 302 expression tags across 24 files matched source positions and each had one typed child. One file had no expression tags. |
| Render-scope expression model | The raw hostname fixture yielded one row and its encoded control yielded none. The query emitted no rows on the 25 files. Their semantic coverage remains inconclusive. |

The configuration fixture compiled pinned headers and footers for Bootstrap,
Footstrap, and Material. Missing and malformed configured headers had no
target without a fallback. The ordered fallback selected the first compiling
eligible theme. The Lua control verified the call at the stubbed bridge
boundary. These observations are scoped to the tested configurations.

The [per-file receipt](pinned-luci-markup-checks.json) records the exact
25 paths and source hashes, include call locations and outcomes, and
expression child counts.
