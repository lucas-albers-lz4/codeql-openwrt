# Named checks for the pinned LuCI markup profile

The [released Linux scan](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/47292224127)
extracted all 25 markup files from LuCI
`2969beb51d64bef71ac17351c8393c099f37082c` without extraction errors.
The immutable release recorded model coverage as inconclusive for all
25. The local checks below used CodeQL 2.27.6 and the producer candidate
reviewed in [PR #198](https://github.com/lucas-albers-lz4/codeql-ucode/pull/198).
An include replay at the producer merge `209b8c6e9b6c48595407e2e941e88a9a639087c2`
matched all 33 decoded call results byte for byte. The replay re-ran the
query against an isolated copy of the audited database.

| Named check | Observed result |
| --- | --- |
| Direct include lookup | 33 calls across 16 files. The candidate returned 30 calls resolved to four distinct paths, two computed theme calls and one conditional Lua fallback. Nine files had no direct include. |
| Expression syntax | All 302 expression tags across 24 files matched source positions and each had one typed child. One file had no expression tags. |
| Render-scope expression model | The raw hostname fixture yielded one row and its encoded control yielded none. The query emitted no rows on the 25 files. Their semantic coverage remains inconclusive. |

The configuration fixture compiled pinned headers and footers for Bootstrap,
Footstrap, and Material. Missing and malformed configured headers had no
target without a fallback. The ordered fallback selected the first compiling
eligible theme. The Lua control verified the call at the stubbed bridge
boundary. These observations are scoped to the tested configurations. The per-file receipt
links those controls to the exact header, footer, and guarded Lua call sites.

The [per-file receipt](pinned-luci-markup-checks.json) records the exact
25 paths and source hashes, include call locations and outcomes, and
expression child counts.

## Local run provenance

The database came from the reviewed pinned source-stage hashes and the
extractor built from producer `42477b6740c6c1da70959fc6cfa0ba2d915bca97`.
Its binary SHA-256 is
`30ec2c8708c4c13161f686da5cac0cd3608fbae23bc5bd337d1ac7ed3f090653`.
The include run used the working library patch later committed as
`7a19372b059d39b94e16b94b6bbb007512fa8e1d`; the expression runs used that
commit plus untracked audit queries. The raw files below are identified by
name and hash. The committed receipt normalizes stage paths and projects
each result into per-file counts or include locations and destinations.

| Local run directory and raw file | SHA-256 |
| --- | --- |
| `markup-25-run-2.27.6/SuccessfullyExtractedFiles.json` | `2cedd6497be252881ed017cd9eb75e35ab5738dfe6d331fd5b8f05f82da2ff94` |
| `markup-header-candidate/result.json` | `f07e555f90b1c8a8a009b663102a4730638b091a6f649f8185c160b6758a41c7` |
| `markup-expression-child-wave-01/result.json` | `6dd5e141d5b316b7f17110f9d24a3e9c2ef0959f8b4f62a6e4c3d0654c6d82ab` |
| `markup-expression-model-wave-01/result.json` | `99c74dd6e03ab89d003e95cfbdf209ccf640b3cffac1781f8a882a0a63ba0d0b` |

The following commands use normalized run paths. Each query used its own
database or writable copy and exited zero along with its decode. Queries
were `diagnostics/SuccessfullyExtractedFiles.ql`,
`LuciMarkupIncludeInventory.ql`, `LuciMarkupExpressionChildAudit.ql`,
and `m4/MarkupSubstitutionSink.ql`, under the producer query pack.

```sh
codeql database init "$db" --language=ucode --search-path="$extractor" --source-root="$stage"
codeql database index-files "$db" --language=ucode --include='**/*.ut' --include='**/*.uc' --working-dir="$stage"
codeql database finalize "$db"
codeql query run "$pack/src/$query" --database="$db" --search-path="$search" --additional-packs="$pack/lib" --output="$bqrs" --threads=1 --ram=2048
codeql bqrs decode --format=json --entities=url,string "$bqrs"
```

The successful local database run spent 0.45 seconds initializing, 0.61
seconds indexing, and 1.21 seconds finalizing. The include, expression-child,
and expression-model queries reported evaluation durations of 94, 56,
and 60 milliseconds. These are separate local phases.
