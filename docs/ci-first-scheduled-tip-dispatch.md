# Automatic default-tip scan dispatch is paused

Decision (2026-12-02): `codeql-ucode` still has material language,
model and query-coverage gaps. The CI pilot can continue with read-only
discovery and explicit, reviewed scans; automatic OpenWrt/LuCI scans are
premature. The GitHub Actions dispatcher workflow was disabled immediately,
then this repository change removed its `workflow_run` trigger and
`actions: write` dispatch job. The remaining pull-request contract
checks the tip selector only. It cannot dispatch a scan.

The existing `incoming-discovery-manual.yml` schedule remains read-only:
it records upstream observations, checkpoints and bounded first-parent gaps.
`default-branch-commit-scan.yml` remains an explicit
`workflow_dispatch` path for reviewed source/control identities. It
independently verifies the linked discovery inputs, frozen source policy,
pinned release, extraction identities and SARIF. A successful manual scan
is evidence for that bounded run, not a standing security-coverage claim.

The historical automatic pilot selected only the latest observed tip per
changed repository, up to two dispatch requests after a successful scheduled
discovery. It did not scan every intervening commit or PR head and could
duplicate read-only scans on rerun. The retained selector
`tools/ci_first_tip_dispatch.py` and its controls may help a later design,
but are not an active dispatch path.

Before reintroducing automatic scans, make a separate reviewed decision
about the intended corpus, supported syntax/model/query coverage, historical
positive and eligible near-miss controls, unsupported-result reporting,
versioned producer release and consumer pin. Test a fresh producer-to-consumer
handoff on that release. A future PR must explicitly restore a trigger and
write permission; enabling the old GitHub workflow alone is insufficient
after this change.
