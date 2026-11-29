# LuCI event policy delta v0.1

Status: source reviewed for issue #274; policy candidate pending independent
review. The full, separately versioned policy is
[current-corpus-source-v0.8-luci.json](current-corpus-source-v0.8-luci.json),
SHA-256 `4aa6689fbd03ea414487e29adf0d818ed9e78747cf3f4f17ec6404de54d54441`.
The decision delta is
[luci-event-policy-delta-v0.1.json](luci-event-policy-delta-v0.1.json), SHA-256
`16689fd1fb5ef52644e6743c69c1ce1e3a7ddbba8f4b35717af02dbb156e774d`.
Frozen v0.6 remains unchanged and stays assigned to OpenWrt and the existing
non-LuCI lanes.

## Pins and evidence

The retained LuCI released-scan artifact is run 46164292911, artifact
15271225502. Its inventory SHA-256 is
`61394c558c168dbaae43ebce0c3ade4f9dffaee5bcac02e57e73ff331b712113`; its
source/control identity receipt pins base and control
`3ec49a92108d1f43dbe05c65311a04c05d090325` (tree
`786d364cda567e1ea4d13d1f778e23dd932181e3`) and head
`2969beb51d64bef71ac17351c8393c099f37082c` (tree
`4204583638f7dfbdf4b9bf4cc49662f27c33aaa1`). The inventory binds frozen
v0.6 SHA-256
`9c004ed477665f6567a071eac45051445c61019af927bfa4e51bae4c50ebd490`.
The complete recursive LuCI head tree was checked without truncation. Details
and the source-review reproduction are retained in
`coverage-wave-work/new-wave-scan-drift/{REVIEW-PACKET.md,SOURCE-SUPPLEMENT.md,SOURCE-REVIEW-RECEIPT.md}`.

This records source-level identities and projections. It does not establish
package configuration, successful package builds, IPK contents, target image
membership, installed bytes, runtime behavior, or security coverage.

## Thirteen new candidates

Each path is selected as a conditional source-stage projection. Eleven paths
end in `.uc`; two extensionless RPCd Ucode paths are also selected. The package
directory and the `luci.mk` staging rules provide the source-path mapping; the
candidate mode, Git blob, SHA-256, and source path are recorded per row in the
JSON delta. All destinations are unique and do not collide with frozen selected
destinations. The route oracle classified all 13 as plain: four
`rpcd_raw_mode_full_path`, eight `ucode_extension`, and one `ucode_shebang`.
The exact `luci.batadv` near miss loses its reviewed route when moved outside
`/usr/share/rpcd/ucode/`; it is not admitted by extension alone.

| Package owner | Candidate paths | Proposed route |
| --- | --- | --- |
| `luci-app-sfp-info` | `applications/luci-app-sfp-info/root/usr/share/rpcd/ucode/sfp-info.uc` | rpcd raw path |
| `luci-app-strongswan-swanctl` | `applications/luci-app-strongswan-swanctl/root/usr/share/rpcd/ucode/luci.swanctl` | rpcd raw path |
| `luci-base` | `modules/luci-base/ucode/authplugins.uc`; `modules/luci-base/ucode/luciplugins.uc` | ucode extension |
| `luci-mod-dashboard` | `modules/luci-mod-dashboard/root/usr/share/ucode/luci/dashboard/temperature.uc` | ucode extension |
| `luci-plugin-2fa` | `plugins/luci-plugin-2fa/root/usr/libexec/generate_otp.uc`; `plugins/luci-plugin-2fa/root/usr/share/ucode/luci/plugins/auth/login/bb4ea47fcffb44ec9bb3d3673c9b4ed2.uc` | shebang; ucode extension |
| `luci-plugin-auth-example` | `plugins/luci-plugin-auth-example/ucode/plugins/auth/login/d0ecde1b009d44ff82faa8b0ff219cef.uc` | ucode extension |
| `luci-plugin-csp` | `plugins/luci-plugin-csp/ucode/plugins/http/headers/c0ffee2cf63e160c091224d95d69cdff.uc` | ucode extension |
| `luci-plugin-examples` | `plugins/luci-plugin-examples/ucode/plugins/http/headers/0aef1fa8f9a045bdaf51a35ce99eb5c5.uc`; `plugins/luci-plugin-examples/ucode/plugins/http/headers/263fe72d7e834fa99a82639ed0d9e3bd.uc` | ucode extension |
| `luci-proto-batman-adv` | `protocols/luci-proto-batman-adv/root/usr/share/rpcd/ucode/luci.batadv` | rpcd raw path |
| `luci-proto-openvpn` | `protocols/luci-proto-openvpn/root/usr/share/rpcd/ucode/luci.openvpn.uc` | rpcd raw path |

No candidate requires an `unsupported` disposition under the reviewed source
route oracle. Package recipe declarations and common staging rules remain
conditional source mapping; none proves that a package is selected or installed.

## Nine missing baseline identities

These identities are retired from a future LuCI corpus version, rather than
reclassified as exclusions. Exclusions describe present candidate files; these
nine old source paths are absent from both event endpoints.

- Five Footstrap partials (`brand.ut`, `icon.ut`, `logout.ut`, `notices.ut`,
  `search.ut`) were deleted in commit
  `a1407626fd11ddeda5a5b4b7f1da7d0b8307e721`. The commit describes single-use
  partials being inlined. That supports source-history retirement, not a
  one-to-one replacement mapping.
- `luci-theme-openwrt-2020` `footer.ut` and `header.ut` are absent with their
  owner tree; the tree removal is commit
  `d5d31d83c166319bf87737ea7a41b981ac37b66c`.
- `luci-theme-openwrt` `footer.ut` and `header.ut` are absent with their owner
  tree; the tree removal is commit
  `59b4e336d732f493f51e77563ae4f73251983b8f`.

Bootstrap and Footstrap currently declare `PKG_PROVIDES` aliases for the old
theme package names. Those metadata aliases do not prove upgrade, install, or
runtime replacement behavior, so the delta makes no such claim.

## Changed recipe inputs remain gated

The recipe review compares the frozen v0.6 LuCI pin to the reviewed source
head, using the union of old and new selected owner roots. It finds 17 relevant
tree-entry transitions: 11 within old selected-owner roots (including two
removed theme Makefiles) and six added new-owner Makefiles. The JSON records
the exact old and new mode, type, and Git blob identities. Most notably,
`luci.mk` adds conditional `UtMin` compilation of `.ut` files, so
source-template projections cannot be treated as installed-byte identities.
The observed helper default `LUCI_MINIFY_UT?=1` is not evidence that a given
build enabled or ran the transform. The 13 additions include two extensionless
RPCd paths; source-stage selection does not resolve package recipe admission.

The event policy registry assigns v0.8 only to the LuCI event lane. OpenWrt
continues to use v0.6 and the five reviewed OpenWrt recipe transitions from
issue #273. The policy migration binds its v0.6→LuCI-head transition set; later
events compare against the new LuCI pin and still fail closed on unreviewed
recipe changes. No generic revision or broad recipe exception is proposed.

## Controls and next step

The focused test checks the exact roster, counts, identity shape, destination
uniqueness, retirement separation, and relevant recipe inventory. It also
checks the rpcd routing boundary and template-vs-Ucode route control. Run it
with:

```sh
python3 -B -m unittest tools.test_luci_event_policy_delta -v
```

The policy selector, event manifest builder, default-branch builder, and
current-corpus validation must all select the same exact repository-scoped
policy digest. Focused tests exercise that interface and reject wrong policy
or source identities. No live event scan, extraction, diagnostics comparison,
or CodeQL result is claimed here.
