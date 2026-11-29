# OpenWrt recipe review for #273

This source-only review applies to the exact Git entries below. The frozen v0.6
corpus policy remains pinned to OpenWrt commit
`bce40f6a15c273778061e8fceced7b9e0f58d99b`, tree
`aad77be60ad2931cfc99f6eb49afd7d72843325e`. Discovery control was
`33636a0fd4158a35ebaff569d91ecfba7fa02e7c`, tree
`a7133df2c05f3c614c26e0dfadcd8b31c55c4b63`; source was
`8cad97a221ca6481e693fb41fd460c22e7c94f11`, tree
`4c6e28e7a9843eb6157ad9fe7671e10d0f4e623e`. See the
[failed run and retained discovery artifact](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/46164290133).
Full source bytes were independently fetched at both policy and source commits;
Git blob identities and SHA-256 were recomputed. Each entry is mode `100644`,
type `blob` at both commits. The control and source entries are identical per
the retained complete-tree review.

| Input | Policy blob → source blob | Source bytes, SHA-256 | Decision |
| --- | --- | --- | --- |
| `include/rust-values.mk` | `7493c0d9e8e66d712212fbaae6631d7773012305` → `dbd015a3df192efcc3216ba5d85f3bd0153c55b2` | 16411, `99660fdea20569dad76a8bc7560860017698d8ca381ad569f7e6727c7dd2ed0c` | Cargo target-specific flags become `RUSTFLAGS`. Rust builds may change; the selected ucode source projections do not depend on this variable. Admit this exact transition. |
| `include/toplevel.mk` | `a8a57647f9a91e7ecd2c27103d14b96beec44a28` → `c92366b9a6fbd204bd9b5e4125e587d593a4080a` | 11522, `af1fa7826847cab812cea28459dc0cc9946c790a17fd44ce0155cbf71618eb45` | Adds module makefiles to package scan freshness dependencies. It changes rescan triggers, not source staging routes. Admit this exact transition. |
| `package/base-files/Makefile` | `910a3daa3fa545453e72423b463c1781078d9e8b` → `19451a6a7e5b9f44d9f6c8259e18afaf09a08a9e` | 9476, `101374fc9d6064b33a016e7a4aa83a468aa20a0b029b968bfcaeb4549fb1ea41` | Removes `/etc/profile` from conffiles and adjusts profile directory creation. The unchanged bulk copy covers selected `files/usr/libexec/duid-generate`; target overlays remain possible. Admit this exact transition. |
| `package/boot/uboot-tools/Makefile` | `0219fc25f28806e9fa8968c876f49e441ba5c695` → `11d8064dc271a9fc76401fed0b2bda6503e31d98` | 3692, `aa4c824742b59ed47cc6883f2eb1080bc9aede6e65d41265c693af6fc6cfb007` | Package release 4 to 5; the selected `fw_loadenv` install rule is unchanged. Admit this exact transition. |
| `package/network/services/hostapd/Makefile` | `b54dfa99b80c5ec1dda48d44c9be54734829a914` → `827f6c2ca053bca3f9094211ba055633fb7343c6` | 26738, `19ea52becf06cea83de2bac198e739cb3fa7d871f82e01b97ba7fd1d6f394463` | Package release 9 to 10 affects versioned dependencies; selected `hostapd.uc` and `wpa_supplicant.uc` install rules are unchanged. Admit this exact transition. |

These are recipe decisions, distinct from selected ucode identities. The four
named selected source blobs were unchanged across policy, control and source in
the retained source review; candidate inventory at both discovery endpoints
reported 51 selected and one excluded. The oracle still checks all candidates,
source routes and excluded bytes independently. Each exception requires the
frozen policy pin and exact old and new mode/type/blob; another recipe, deletion,
mode change, or later content change fails closed. A return to the original
entry has no recipe delta. Source staging does not establish package selection,
build results, installed bytes, runtime behavior, extraction or security coverage.
No scan is claimed by this review.
