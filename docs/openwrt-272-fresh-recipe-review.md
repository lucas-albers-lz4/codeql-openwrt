# Fresh OpenWrt recipe review for #272

The scheduled [run 46283687389](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/46283687389) failed source admission on consumer `44d19d7179b623a66ffdeb66f310d1119c1787c6`. Its source was `139ef4ec9899ded9a57a409da17a3d176eeedb8a` (tree `282af594c27e04cc41db26ae19aee963b6f3f052`), control `7e7770d865450d7d4124e4599eefae9231ca62e1` (tree `15d08255d40c7ad1c9b723c2d5788fde91257205`). Frozen policy pin remains `bce40f6a15c273778061e8fceced7b9e0f58d99b`. The five transitions in [the prior review](openwrt-273-recipe-review.md) have identical blobs at the earlier reviewed source and at both fresh endpoints. Two additional shared inputs changed. Full source bytes at policy, prior source, control and fresh source were fetched and Git blob and SHA-256 identities independently recomputed. Each listed entry is mode `100644`, type `blob`, and both fresh endpoints share the source blob.

| Input | Policy blob → source blob | Source SHA-256 | Source-staged decision |
| --- | --- | --- | --- |
| `include/image.mk` | `dbb355e0e01c595c17bf5e12942ff8855c96c755` → `28e18ca318f386d9b9389090b4fb299ce61b7b8c` | `593e00fb5afd77ca7c67c15abb9a78c13870f001c4f407324fffa94000b9da9c` | Per-device rootfs package manifests affect package configuration; image-builder package variables are reset and populated from `IB_PACKAGES`, and image and artifact targets receive manifest paths. Admit this exact transition for source-staged projections. |
| `include/rootfs.mk` | `f1840e972a325d81e08e584af95fcbd73c9bc892` → `081c7641b209f2056c563dd9f967645d183c00df` | `d174c8776c0c08e11ed4ec0611df1b875667764d6a48451d267a1ed8a3a9b867` | Adds a package manifest helper using APK or opkg according to configuration. Admit this exact transition for source-staged projections. |

These changes can affect package selection and image construction. The decisions do not establish package selection, installed bytes, image behavior, extraction, or security coverage. The source inventory reported 51 selected and one excluded; admission preserves their independent source-based checks and projections. Each exception is limited to the exact frozen-pin old and new mode/type/blob tuple. Other changes still fail closed and future source and control pins require inspection. No scan is claimed here.

A local source-first oracle check against the exact source and control commits
above verified the seven recipe tuples, all 51 selected source route and
proposed destination projections, and the excluded source digest against the
frozen policy. This oracle reads pinned Git blobs and fixed policy paths; it
does not execute `image.mk`, `rootfs.mk`, or any other Make recipe. The check
therefore says nothing about which packages or bytes a built image contains.
