# LuCI sfp-info recipe transition review for #272

This is a preflight of the current LuCI default-branch tip
`12a630342bcd0ee5bdc16607f8a53d5b7d4acd83` (2026-12-01), not a
claim that a later scheduled discovery observed that same tip. The previous
successful scheduled source was
`50e4585f1064f27edb054f7469d6751e3b5fef1b`. The v0.8 LuCI
source-staged policy is frozen at
`2969beb51d64bef71ac17351c8393c099f37082c`.

The current-tip diff against the previous scheduled source changes only
one recipe inside a selected LuCI owner:
`applications/luci-app-sfp-info/Makefile`. Full bytes at the policy pin
and current tip were fetched from the upstream contents API; local
`git hash-object --stdin` and SHA-256 checks matched the Git blob IDs.
The previous scheduled tip has the same recipe blob as the policy pin.
Each entry is a regular `100644` blob.

| Identity | Policy pin and prior scheduled source | Current tip |
| --- | --- | --- |
| Git blob | `11af235c616c603a3a02a5968d88ee715f9234af` | `b056e6c1dc55ffb59c7b9bf3dd9435f73c553481` |
| SHA-256 | `bf25b8e9776b145edaae7dadd12b9c001f5c8173dfaa2dc2951013876d24cbe5` | `9ccee5ca8bded2e7aeb9848aecde2a545f88e97aa2aa9252ac376e762e648b9e` |

The entire recipe diff changes `PKG_VERSION:=1.0` /
`PKG_RELEASE:=2` to `PKG_VERSION:=1.1` /
`PKG_RELEASE:=1`. It does not alter the recipe's selected source
install projection. The selected
`root/usr/share/rpcd/ucode/sfp-info.uc` changed concurrently and remains
a regular `.uc` source with a ucode shebang; its current-tip Git blob is
`a60f0b1627498426e49a761ce879722ca76f40e8`, SHA-256
`d5c5fbe5cef4bb935acf8692eccda9ee2637b723c05454373f6dc5e14ec8c5d3`.
The existing event oracle permits selected-content changes only after
rechecking the current Git bytes and expected route. This review does not
preapprove a security result or assert the new source's semantics.

Decision: admit only the exact old/new Makefile entry when the frozen v0.8
LuCI pin matches. Other recipe changes, deletions, mode/type changes,
unreviewed source paths and route changes still fail closed. The new
targeted test checks these controls. Package version and source changes may
alter installed bytes or runtime behavior, which this source-staged policy
does not verify. A later scheduled run must be judged at its actual observed
tip; this preflight may become stale.

An actual local source-first preflight fetched both exact Git trees and ran
`tools.full_tree_candidates.compare` plus
`tools.event_corpus_manifest.unreviewed_recipe_changes` with this patch:
`inventory_ready`, 73 candidates, 69 selected, four excluded, zero
unreviewed and zero missing baseline paths. The only relevant recipe
transition was the exact reviewed `sfp-info/Makefile` entry. This preflight
does not run CodeQL or authenticate a future scheduled observation.
