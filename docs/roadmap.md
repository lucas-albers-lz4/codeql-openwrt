# Contract roadmap

This roadmap uses current tracked contracts at the revisions in its source links.
It does not reconstruct `PLAN.md`.
It assigns no meaning to historical section numbers.
It records the inventory scheduled in [OpenWrt #69](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/69).
It does not claim that any issue is closed or that the inventory provides coverage.

The related epics are [OpenWrt #56](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/56) and [ucode #43](https://github.com/lucas-albers-lz4/codeql-ucode/issues/43).

The paired roadmap is in [codeql-ucode](https://github.com/lucas-albers-lz4/codeql-ucode/blob/main/docs/roadmap.md).

## Ownership and limits

`codeql-openwrt` owns the corpus, schema, policy facts, and reports.
`codeql-ucode` owns the ucode extractor and CodeQL packs.
A reserved role does not prove that its analysis exists.
It does not assign work.
Sources: [openwrt:docs/pack-contract.md:3-19](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L3-L19), [ucode:README.md:3-32](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/README.md#L3-L32), [openwrt:docs/pack-contract.md:114-118](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L114-L118).

The policy contracts cover named HTTP gates and bounded C behavior.
The routing policy classifies only the source format.
It does not prove extraction, reachability, command safety, or authorization.
Sources: [openwrt:policy/README.md:76-124](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/policy/README.md#L76-L124), [openwrt:docs/file-routing.md:3-3](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/file-routing.md#L3-L3).

Production `LocalTaint` and `RequestArgsExec` use Models.
Experimental data flow does not replace them.
Missing results and unsupported forms do not establish safety.
Sources: [ucode:README.md:96-141](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/README.md#L96-L141).

The `setLocaltime` table records only the source shape.
It does not establish a sanitizer or prove that a result is safe.
The table does not remove the production candidate.
Sources: [ucode:docs/m4-setlocaltime-construction.md:3-34](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/docs/m4-setlocaltime-construction.md#L3-L34), [ucode:docs/m4-setlocaltime-construction.md:72-99](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/docs/m4-setlocaltime-construction.md#L72-L99).

[OpenWrt #69](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/69) schedules only Step 1: a deterministic inventory of pinned-profile JavaScript files and source sites.
The #69 inventory adds no taint analysis and makes no security or coverage claims.

[OpenWrt #68](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/68) tracks consumer integration and classification consequences for the markup AST-only capability delivered by [ucode #137](https://github.com/lucas-albers-lz4/codeql-ucode/pull/137) for [ucode #56](https://github.com/lucas-albers-lz4/codeql-ucode/issues/56).
At producer revision [`e37b1d2`](https://github.com/lucas-albers-lz4/codeql-ucode/blob/e37b1d298999b43deacc1f0cc1f693e6fe69ff05/docs/markup-ast.md), the documented controls cover selected synthetic markup shapes and the real pinned LuCI `uhttpd.uc` input; they do not establish support for every markup construct.
The existing [luci-ssl inventory report](../reports/m4-luci-ssl-files.md) retains 12 `markup_not_modeled` classification rows, including `uhttpd.uc`; those rows do not demonstrate extraction or analysis.
The producer routing receipt still marks markup inconclusive with `markup_not_modeled`; routing alone does not prove a clean parse, so extraction identities and diagnostics must be checked separately.

The refreshed pinned LuCI profile at `2969beb51d64bef71ac17351c8393c099f37082c`
selected 69 files across 33 packages. The released Linux run recorded
successful extraction for all 25 markup files and zero extraction errors.
All 25 retained the `inconclusive` / `markup_not_modeled` route disposition.
The earlier LuCI profiles had 34 markup destinations. The refresh kept
25 of those destinations and retired nine. Report extraction and model
coverage independently when comparing these profiles.
[Refreshed scan](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/47292224127).
The [named markup checks](../reports/pinned-luci-markup-checks.md) record
local include lookup and expression checks for these exact paths.
Retained reports remain historical snapshots, not evidence of a new paired run.
Markup CFG and data flow remain deferred under [ucode #57](https://github.com/lucas-albers-lz4/codeql-ucode/issues/57); the AST milestone makes no runtime, authorization, dispatcher coverage, or security finding claim.

[ucode #129](https://github.com/lucas-albers-lz4/codeql-ucode/issues/129) tracks the plain dispatcher source inventory.
It is source discovery only and does not promote dispatcher analysis.
HTTP source modeling for the dispatcher, authorization analysis, and QL guards remain deferred under [ucode #58](https://github.com/lucas-albers-lz4/codeql-ucode/issues/58) and [OpenWrt #70](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/70).

Track A and Alloy remain deferred.
The schedule does not change production Models-based queries.
Models-to-DataFlow remains blocked under [ucode #50](https://github.com/lucas-albers-lz4/codeql-ucode/issues/50).

Sources: [OpenWrt #69](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/69), [OpenWrt #68](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/68), [ucode #50](https://github.com/lucas-albers-lz4/codeql-ucode/issues/50), [ucode #56](https://github.com/lucas-albers-lz4/codeql-ucode/issues/56), [ucode #57](https://github.com/lucas-albers-lz4/codeql-ucode/issues/57), [ucode #58](https://github.com/lucas-albers-lz4/codeql-ucode/issues/58), [ucode #129](https://github.com/lucas-albers-lz4/codeql-ucode/issues/129), [openwrt:docs/pack-contract.md:3-19](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L3-L19), [openwrt:docs/pack-contract.md:114-118](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L114-L118), [openwrt:docs/pack-contract.md:133-133](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L133-L133).

## Ordered dependencies

This order describes the contract boundaries for a paired handoff.
The producer and consumer can prepare their separate prerequisites in parallel.
The family contracts define the applicable details.

### 1. Corpus and contract context

The corpus lock, profile, schema, grants, and independent expectations define the consumer context.
Joins require the same `corpus_revision` and `profile`.
The producer-local `analysis_revision` is not a cross-producer join key.
Sources: [openwrt:docs/pack-contract.md:19-57](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L19-L57), [openwrt:docs/pack-contract.md:204-257](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L204-L257).

### 2. Producer and consumer prerequisites

The producer clones the pinned grammar before it initializes the generator.
After it initializes the generator, the producer applies the patches.
It then builds the extractor.
Sources: [ucode:README.md:7-32](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/README.md#L7-L32), [ucode:patches/README.md:3-16](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/patches/README.md#L3-L16).

The producer selects the installed root and input paths.
For a staged root, extraction status alone does not establish completeness.
The producer examines `routing.json`, exact `SuccessfullyExtractedFiles` identities, and `ExtractionErrors` before it accepts query results.
Sources: [ucode:README.md:34-66](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/README.md#L34-L66).

The consumer independently establishes the relevant policy grants and expectations.
The typed `setBlockDetect` import also requires a coherent retained state.
Sources: [openwrt:docs/pack-contract.md:40-57](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L40-L57), [openwrt:docs/setblock-typed-import.md:11-27](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/setblock-typed-import.md#L11-L27).

### 3. Bounded observation

A source table describes only its supported source shapes.
For example, the `getBlockDevices` table does not prove that runtime code registers or runs the callback.
The family contract defines the table fields, source locations, and limits.
Sources: [ucode:docs/m4-getblock-effect-table.md:3-26](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/docs/m4-getblock-effect-table.md#L3-L26).

The `setLocaltime` table represents one construction as six rows.
The producer contract requires consumers to examine source bytes, routing, and extraction diagnostics independently.
Consumers must use their own pinned source-first oracle.
The table carries no policy or safety authority.
Sources: [ucode:docs/m4-setlocaltime-construction.md:36-59](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/docs/m4-setlocaltime-construction.md#L36-L59).

### 4. Consumer assessment and preservation

The consumer assesses policy with its own grants and expectations.
The typed `setBlockDetect` import preserves required unknowns and additional unknowns.
A successful reimport is byte-idempotent.
Sources: [openwrt:docs/setblock-typed-import.md:11-27](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/setblock-typed-import.md#L11-L27).

The `getBlockDevices` adapter preserves unrelated report rows.
It does not write grants.
Sources: [openwrt:docs/pack-contract.md:204-257](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L204-L257).

### 5. Evidence for a new paired run

A live paired run requires a reviewed consumer context.
That context binds both repository revisions and the actual inputs.
An execution claim requires evidence that a trusted runner observed the run.
The evidence must include diagnostics, outputs, and receipts.
A scoped completeness claim needs an independent oracle.
Sources: [openwrt:docs/pack-contract.md:76-108](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L76-L108), [openwrt:docs/setblock-handoff-checks.md:5-14](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/setblock-handoff-checks.md#L5-L14), [openwrt:docs/setblock-handoff-checks.md:18-38](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/setblock-handoff-checks.md#L18-L38).

The offline `setBlockDetect` bundle checker does not prove that a run occurred.
It does not prove that the outputs are fresh.
That checker covers CSV, not the typed `setBlockDetect` import.
Sources: [openwrt:docs/setblock-handoff-checks.md:5-14](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/setblock-handoff-checks.md#L5-L14), [openwrt:docs/setblock-typed-import.md:29-35](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/setblock-typed-import.md#L29-L35).

### 6. Retained reports and test evidence

The CSV handoff contract requires retained inputs, reports, and reimport results.
It also requires retained test results for both recorded revisions.
A check of historical records does not prove that a new live run occurred.
Sources: [openwrt:docs/setblock-handoff-checks.md:122-139](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/setblock-handoff-checks.md#L122-L139), [openwrt:docs/pack-contract.md:76-108](https://github.com/lucas-albers-lz4/codeql-openwrt/blob/4b767dc178fed8e06b918459c1534780b3f4af56/docs/pack-contract.md#L76-L108).

The producer interchange checks preserve historical identities and unknowns.
A query reference does not prove that the query ran.
Sources: [ucode:docs/interchange.md:19-46](https://github.com/lucas-albers-lz4/codeql-ucode/blob/ecfc24e992674891c5305f7d2505156238868df9/docs/interchange.md#L19-L46).
