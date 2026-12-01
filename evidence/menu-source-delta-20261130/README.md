# Six-file LuCI menu source comparison

This retained source-only baseline supports a future profile-admission decision. It compares exactly the six historical report paths at LuCI commits `b2e0be4b46ec0fd43394c081fa7c50657af14011` and `688b22fbc420365fe9d24d87db1767d83b49a257`. It observes 60 and 63 declarations respectively: three additions and four order-only changes. `oracle.json` retains full source, route, JSON pointer, spec and blob identities, file sizes and SHA-256 hashes, and the complete changes. It is the independently reviewed source-first receipt from [the planning packet](https://github.com/lucas-albers-lz4/codeql-ucode/issues/58), generated against OpenWrt consumer `5c1cc3610ab4076509e382b07117f409e454d299`; its original SHA-256 is `b7e5af966c316306e6abf12515fb32c7b2e7ca6c1cc4ac057a507661fbfdfeed`.

Run `python3 evidence/menu-source-delta-20261130/verify.py /path/to/luci-git-repository` with both commit objects available. The verifier reads Git objects, not the working tree, and checks the complete typed inventories and delta against the retained receipt. Git replacement objects are disabled. Duplicate keys and non-JSON numeric constants are rejected. This is an integrity comparison to the retained baseline, not authentication of the Git repository or receipt.

The denominator excludes all other source paths, including any added or removed menu files, and does not establish a newer profile's package closure or admission. It makes no installed-byte, runtime routing, authorization, or security claim. The historical report, lock, and production loader remain separately scoped.

Refs [ucode #58](https://github.com/lucas-albers-lz4/codeql-ucode/issues/58) and [OpenWrt #70](https://github.com/lucas-albers-lz4/codeql-openwrt/issues/70).
