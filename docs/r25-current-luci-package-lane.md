# Historical LuCI R2.5 package lane

The 25.12 native APK gate covers LuCI base and Wi-Fi scripts. The historical
cb87 IPK fixtures retain the narrower adblock and status package evidence
for their original pins. Their workflow now runs the offline contract.
[Native APK inputs](../evidence/native-apk-25-12/README.md)

The historical adapter accepts these three identifiers:

- `luci-base-cb87` (OpenWrt `x86_64`)
- `luci-app-adblock-fast` (`all`)
- `luci-mod-status` (`x86_64`)

`docs/r25-current-luci-package-lock.json` pins the original artifact run/ID/name
and outer ZIP digest for build provenance. It also pins the retained Git path
and blob, IPK digest, package control identity, source oracle, all source
revision/tree identities, and whole-package member inventory. The member
inventory binds every regular data member path, mode, and digest to the pinned
raw IPK digest. The source oracle independently marks every regular data member
as plain, markup, or excluded for the released extractor.

The pre-run expectation is zero default-suite SARIF results for each package.
This is a falsifiable, source-derived hypothesis for the released
`DirectRpcShellWord` rule. It is not a recorded observation. The consumer still
checks exact routed and successful-file identities, zero extraction errors,
resolved released rules, SARIF structure, and result count. Any result count
change fails closed for review. Markup remains inconclusive and is not reported
as successful plain-Ucode extraction. The diagnostics and result rule have
separate acceptance checks; the zero result hypothesis is not a coverage claim.

The wrapper reuses the R3 immutable-release bootstrap to verify the tag and
release immutability, producer bundle, verifier, CodeQL archive and binary,
pack locks, and exact resolved suite. Before bootstrapping the release, it
validates each retained regular blob in the clean checkout against the
Git and independent IPK pins. The shared package runner writes the verified
bytes into its private input directory, then invokes the strict IPK stage
parser and coverage verifier for the current profile set. The preflight
and package receipts record the exact Git identities.

Before each package producer invocation, the wrapper writes a safe tar archive
of that complete private analysis stage and verifies the archive's paths,
bytes, types, and modes. After producer execution, it reopens the raw successful-
file and extraction-error query JSON and resolved-suite JSON, checks the exact
successful path multiset and empty error rows, confirms resolved query paths
inside each producer-private bundle copy against normalized paths from the
verified shared bundle, and joins their hashes and rows to the stage, coverage
manifest, and producer receipt. This includes hidden files such as
`etc/luci-uploads/.placeholder`; the workflow also enables hidden-file upload
for its explicitly scoped run-owned stage, receipt, command, stage archive, IPK, and
producer-output paths. Package analysis stages use private `0600` copies. They
do not attest installed file mode: the source-first whole-IPK inventory and raw
IPK pin retain that separate mode evidence. Each stage archive is created
before its package scan so a later scan or acceptance failure still retains
that package's stage.

The historical workflow runs only offline contract tests on pull requests.
Its former `run_scan` dispatch and live producer job have been retired. The
active 25.12 native package check is the `native-25-12` lane of
`installed-byte-manual.yml`.

## Scope limits

The three package builds and IPKs are retained evidence from the source-pinned
OpenWrt/LuCI builds listed in the lock. The retained IPK blobs carry those exact
package bytes. The expected zero SARIF count applies to that pinned case.
The extraction diagnostics and released query establish the results for the
declared historical package stages.
