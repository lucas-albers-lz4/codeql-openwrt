# Historical wifi-scripts IPK experiment

The historical Linux experiment used two independent x86/64 OpenWrt builds
at `4e9642517b48bae612ff10fb72fb9199e559500e`. Their resolved configs
differed only at `CONFIG_WIFI_SCRIPTS_UCODE`. The source-first oracle was
copied from the ledger's `evidence/mvp-wifi-scripts-extraction-20261124/source-first-oracle.json`.
The byte comparison covered staged files, source hashes, archive members
and the shared shell/Ucode path. It preserved 17 Ucode-looking members in
the enabled package and seven in the disabled package. The work used
isolated Linux build roots and captured both archives, configs, commands,
statuses and GNU time records.
[Historical Linux run](https://github.com/lucas-albers-lz4/codeql-openwrt/actions/runs/45548269425)

The historical package workflow now retains only the offline comparator
and shell checks. The supported 25.12 package check uses the Wi-Fi APK
and verifies it with its signed index.
[Native APK inputs](../../evidence/native-apk-25-12/README.md)

Run the offline checks with `python3 -B -m unittest discover -s tools/wifi-ipk -p 'test_*.py' -v`,
`bash -n tools/wifi-ipk/run.sh` and `actionlint .github/workflows/wifi-ipk-manual.yml`.
