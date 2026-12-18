import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from unittest.mock import patch
from tools.base_openwrt_linux import (
    PROFILES, ROOT, UBUS_ORACLE, UBUS_QUERY, checked_ubus_sites, read_profile, run_base,
    safe_path, stage_profile, ubus_query_digest,
)


class BaseOpenWrtTests(unittest.TestCase):
    def test_ubus_inventory_requires_the_reviewed_profile(self):
        with self.assertRaisesRegex(RuntimeError, "base-25-12 profile"):
            run_base(None, None, None, "test", ubus_inventory=True)

    def test_ubus_inventory_requires_query_bytes_from_verified_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            manifest = bundle / "bundle-manifest.json"
            manifest.write_text('{"files": []}')
            with self.assertRaisesRegex(RuntimeError, "does not include"):
                ubus_query_digest(bundle)
            query = bundle / UBUS_QUERY
            query.parent.mkdir(parents=True)
            query.write_bytes(b"reviewed query")
            sha = hashlib.sha256(query.read_bytes()).hexdigest()
            manifest.write_text(json.dumps({"files": [{"path": UBUS_QUERY, "sha256": sha}]}))
            self.assertEqual(ubus_query_digest(bundle), sha)
            query.write_bytes(b"changed query")
            with self.assertRaisesRegex(RuntimeError, "differs from bundle manifest"):
                ubus_query_digest(bundle)

    def test_ubus_inventory_checks_location_and_entity_multiplicity(self):
        spec = PROFILES["base-25-12"]
        oracle = json.loads(UBUS_ORACLE.read_bytes())
        self.assertEqual((oracle["source_commit"], oracle["source_manifest_sha256"]),
                         (spec.commit, spec.digest))
        profile = read_profile(ROOT / "docs/openwrt-base-25-12-source-profile.json", spec)
        rows = oracle["rows"]
        self.assertEqual(len(rows), 36)
        self.assertEqual(len({tuple(row) for row in rows}), 36)
        self.assertEqual(sum(row[3] == "ubus" for row in rows), 18)
        files = [{"path": row["proposed_installed_path"]} for row in profile["selected"]]
        stage = ROOT / "example stage"
        tuples = [
            [{"id": identity, "url": {"uri": (stage / path).as_uri(),
                                     "startLine": line, "startColumn": column}},
             path, line, column, receiver]
            for identity, (path, line, column, receiver) in enumerate(rows)
        ]
        decoded = {"#select": {"tuples": tuples}}
        self.assertEqual(checked_ubus_sites(decoded, stage, files, rows), sorted(map(tuple, rows)))
        tuples.append(tuples[0])
        with self.assertRaisesRegex(RuntimeError, "entity identity"):
            checked_ubus_sites(decoded, stage, files, rows)
        tuples[-1] = [{**tuples[0][0], "id": len(rows)}, *tuples[0][1:]]
        with self.assertRaisesRegex(RuntimeError, "differs from source oracle"):
            checked_ubus_sites(decoded, stage, files, rows)
        tuples.pop()
        tuples[0][2] += 1
        with self.assertRaisesRegex(RuntimeError, "staged source location"):
            checked_ubus_sites(decoded, stage, files, rows)
        tuples[0][0]["url"]["startLine"] += 1
        with self.assertRaisesRegex(RuntimeError, "differs from source oracle"):
            checked_ubus_sites(decoded, stage, files, rows)

    def test_mixed_package_profile_includes_markup_and_excludes_mocks(self):
        manifest = ROOT / "docs/openwrt-adblock-snort-source-manifest.json"
        profile = read_profile(manifest, PROFILES["adblock-snort"])
        self.assertEqual(sum(row["expected_route"]["classification"] == "markup"
                             for row in profile["selected"]), 3)
        self.assertEqual(len(profile["excluded"]), 3)
        self.assertTrue(all("/tests/" in row["source_path"] for row in profile["excluded"]))
        with self.assertRaisesRegex(RuntimeError, "manifest digest drift"):
            read_profile(manifest, PROFILES["mwan3-uvol"])

    def test_package_profile_preserves_route_discriminators(self):
        manifest = ROOT / "docs/openwrt-mwan3-uvol-source-manifest.json"
        profile = read_profile(manifest, PROFILES["mwan3-uvol"])
        routes = {row["proposed_installed_path"]: row["expected_route"]["reason"]
                  for row in profile["selected"]}
        self.assertEqual(len(routes), 6)
        self.assertEqual(routes["usr/share/rpcd/ucode/mwan3"], "rpcd_raw_mode_full_path")
        self.assertEqual(routes["usr/sbin/uvol"], "ucode_shebang")
        self.assertNotIn("usr/sbin/mwan3", routes)
        with self.assertRaisesRegex(RuntimeError, "manifest digest drift"):
            read_profile(manifest)

    def test_profile_exact_inventory(self):
        profile = read_profile(ROOT / "docs/openwrt-base-only-manifest.json")
        sources = {row["source_path"] for row in profile["selected"]}
        targets = {row["proposed_installed_path"] for row in profile["selected"]}
        self.assertEqual((len(sources), len(targets)), (51, 51))
        self.assertNotIn(profile["excluded"][0]["source_path"], sources)
        self.assertIn(profile["excluded"][0]["proposed_installed_path"], targets)

    def test_base_25_12_composes_reviewed_profiles_and_records_legacy_omissions(self):
        profile = read_profile(ROOT / "docs/openwrt-base-25-12-source-profile.json",
                               PROFILES["base-25-12"])
        self.assertEqual(profile["source"], {
            "commit": "3ba977cd0d0f2e1e0ae835c467bbc6f7f8f7b9c5",
            "tree": "3a310d4ffeaafad808c3cadbd27583454e1feaf4",
        })
        selected = {row["proposed_installed_path"] for row in profile["selected"]}
        self.assertEqual(len(profile["selected"]), 45)
        self.assertEqual(len(selected), 45)
        self.assertEqual(len(profile["excluded"]), 4)
        self.assertEqual(len({row["source_path"] for row in
                              profile["selected"] + profile["excluded"]}), 49)
        self.assertIn("CONFIG_WIFI_SCRIPTS_UCODE=y",
                      " ".join(profile["configuration_assumptions"]))
        extra_destinations = {
            "usr/sbin/fw_loadenv",
            "usr/share/ucode/cli/modules/mdns.uc",
            "usr/share/ucode/cli/modules/unet.uc",
            "usr/bin/pkgen",
        }
        self.assertTrue(extra_destinations <= selected)
        extra_rows = {row["proposed_installed_path"]: row for row in profile["selected"]
                      if row["proposed_installed_path"] in extra_destinations}
        self.assertEqual({path: row["expected_route"]["reason"]
                          for path, row in extra_rows.items()}, {
            "usr/sbin/fw_loadenv": "ucode_shebang",
            "usr/share/ucode/cli/modules/mdns.uc": "ucode_extension",
            "usr/share/ucode/cli/modules/unet.uc": "ucode_extension",
            "usr/bin/pkgen": "ucode_shebang",
        })

        legacy = read_profile(ROOT / "docs/openwrt-base-only-manifest.json", PROFILES["base"])
        legacy_selected = {row["proposed_installed_path"] for row in legacy["selected"]}
        self.assertEqual(selected & legacy_selected, selected)
        self.assertEqual(sorted(legacy_selected - selected), [
            "lib/netifd/proto-ucode.uc",
            "lib/netifd/proto.uc",
            "lib/netifd/proto/wireguard.uc",
            "lib/netifd/wireless-macaddr.uc",
            "usr/bin/base64decode.uc",
            "usr/libexec/duid-generate",
        ])

    def test_base_25_12_composition_manifest_is_pinned(self):
        original = ROOT / "docs/openwrt-base-25-12-source-profile.json"
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "profile.json"
            manifest.write_bytes(original.read_bytes() + b" ")
            with self.assertRaisesRegex(RuntimeError, "manifest digest drift"):
                read_profile(manifest, PROFILES["base-25-12"])

    def test_manifest_mutation_fails_before_staging(self):
        original = ROOT / "docs/openwrt-base-only-manifest.json"
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_bytes(original.read_bytes() + b" ")
            with self.assertRaisesRegex(RuntimeError, "manifest digest drift"):
                read_profile(manifest)

    def test_pinned_symlink_is_only_accepted_as_an_exclusion(self):
        spec = PROFILES["luci-ranked-first"]
        profile = read_profile(ROOT / "docs/openwrt-luci-ranked-first-source-manifest.json", spec)
        row = next(row for row in profile["excluded"] if row["git_mode"] == "120000")
        entry = f"120000 blob {row['git_blob']}\t{row['source_path']}\0".encode()
        target = b"bootstrap"
        row = {**row, "source_sha256": hashlib.sha256(target).hexdigest()}
        with tempfile.TemporaryDirectory() as tmp, patch(
            "tools.base_openwrt_linux.subprocess.check_output",
            side_effect=[spec.tree.encode(), entry, target, spec.tree.encode(), entry],
        ):
            stage = Path(tmp) / "stage"
            self.assertEqual(stage_profile({"selected": [], "excluded": [row]},
                                           Path(tmp), stage, os.environ, spec), [])
            self.assertFalse(stage.exists())
            with self.assertRaisesRegex(RuntimeError, "source Git identity differs"):
                stage_profile({"selected": [row], "excluded": []},
                              Path(tmp), stage, os.environ, spec)

    def test_stage_paths_are_relative_and_canonical(self):
        for value in ("../outside", "/tmp/abs", "foo/../bar", "foo//bar", "."):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "invalid"):
                safe_path(value)
