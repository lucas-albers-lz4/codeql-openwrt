import hashlib
import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

from unittest.mock import patch
from tools.base_openwrt_linux import (
    LUCI_INCLUDE_ORACLE, LUCI_INCLUDE_QUERY, PROFILES, ROOT, UBUS_ORACLE, UBUS_QUERY,
    checked_luci_include_sites, checked_ubus_sites, inventory_query_digest, read_profile,
    run_base, safe_path, stage_profile, ubus_query_digest, write_luci_include_inventory,
)


class BaseOpenWrtTests(unittest.TestCase):
    def test_ubus_inventory_requires_the_reviewed_profile(self):
        with self.assertRaisesRegex(RuntimeError, "base-25-12 profile"):
            run_base(None, None, None, "test", ubus_inventory=True)

    def test_luci_include_inventory_requires_the_reviewed_profile_and_bundle_member(self):
        with self.assertRaisesRegex(RuntimeError, "luci-dec07 profile"):
            run_base(None, None, None, "test", luci_include_inventory=True)
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle / "bundle-manifest.json").write_text('{"files": []}')
            with self.assertRaisesRegex(RuntimeError, "does not include the LuCI include inventory"):
                inventory_query_digest(bundle, LUCI_INCLUDE_QUERY, "LuCI include inventory")

    def test_luci_include_inventory_does_not_publish_rejected_rows(self):
        spec = PROFILES["luci-dec07"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "out"
            out.mkdir()
            with patch("tools.base_openwrt_linux.run_inventory_query",
                       return_value={"#select": {"tuples": []}}):
                with self.assertRaisesRegex(RuntimeError, "differs from source oracle"):
                    write_luci_include_inventory(SimpleNamespace(root=root), root, None, None, {}, spec, [])
            self.assertEqual(list(out.iterdir()), [])

    def test_default_and_ubus_scans_only_run_the_requested_inventory(self):
        spec = PROFILES["base-25-12"]
        manifest = ROOT / "docs/openwrt-base-25-12-source-profile.json"
        lock = ROOT / "docs/r3-release-lock.json"
        module = "tools.base_openwrt_linux"
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, GH_TOKEN="test-token"),
            patch(f"{module}.subprocess.check_output", side_effect=[b"consumer-sha", b""] * 2),
            patch(f"{module}.Run", side_effect=[
                SimpleNamespace(root=ROOT, env={}, call=lambda *args, **kwargs: None),
                SimpleNamespace(root=ROOT, env={}, call=lambda *args, **kwargs: None),
            ]),
            patch(f"{module}.write_json"),
            patch(f"{module}.stage_profile", return_value=[]),
            patch(f"{module}.bootstrap_verified_release"),
            patch(f"{module}.verify_bundle_inputs", return_value=(ROOT, None, None)),
            patch(f"{module}.finish") as finish,
            patch(f"{module}.ubus_query_digest", return_value="ubus-query-sha") as ubus_digest,
            patch(f"{module}.write_ubus_inventory") as ubus_writer,
            patch(f"{module}.inventory_query_digest") as bundle_digest,
            patch(f"{module}.write_luci_include_inventory") as include_writer,
        ):
            parent = Path(tmp).resolve()
            run_base(lock, manifest, parent / "default", "default", spec)
            ubus_digest.assert_not_called()
            ubus_writer.assert_not_called()
            run_base(lock, manifest, parent / "ubus", "ubus", spec, ubus_inventory=True)
            ubus_digest.assert_called_once_with(ROOT)
            ubus_writer.assert_called_once()
            bundle_digest.assert_not_called()
            include_writer.assert_not_called()
            self.assertEqual(finish.call_count, 2)

    def test_luci_include_inventory_checks_source_target_and_multiplicity(self):
        spec = PROFILES["luci-dec07"]
        profile = read_profile(ROOT / "docs/openwrt-luci-dec07-source-manifest.json", spec)
        oracle = json.loads(LUCI_INCLUDE_ORACLE.read_bytes())
        self.assertEqual(oracle["source"], {"commit": spec.commit, "tree": spec.tree})
        self.assertEqual(oracle["source_manifest_sha256"], spec.digest)
        rows = oracle["rows"]
        self.assertEqual(len(rows), 35)
        files = [{"path": item["proposed_installed_path"], "route": item["expected_route"]}
                 for item in profile["selected"]]
        stage = ROOT / "example stage"
        tuples = [
            [{"id": identity, "url": {"uri": (stage / path).as_uri(),
                                     "startLine": line, "startColumn": column}},
             path, line, column, disposition, target]
            for identity, (path, line, column, disposition, target) in enumerate(rows)
        ]
        decoded = {"#select": {"tuples": tuples}}
        self.assertEqual(checked_luci_include_sites(decoded, stage, files, rows), sorted(map(tuple, rows)))

        for label, index, column, value, error in (
            ("foreign source URI", 0, 0, {"id": 0, "url": {"uri": "file:///outside.ut"}},
             "staged source location"),
            ("wrong source position", 0, 2, 900, "staged source location"),
            ("off-stage target", 0, 5, "../outside.ut", "staged target"),
            ("unresolved with target", 1, 5, tuples[0][5], "staged target"),
            ("wrong staged target", 0, 5, tuples[0][1], "differs from source oracle"),
        ):
            with self.subTest(label=label):
                changed = deepcopy(tuples)
                changed[index][column] = value
                with self.assertRaisesRegex(RuntimeError, error):
                    checked_luci_include_sites({"#select": {"tuples": changed}}, stage, files, rows)
        tuples.append(tuples[0])
        with self.assertRaisesRegex(RuntimeError, "entity identity"):
            checked_luci_include_sites(decoded, stage, files, rows)
        tuples[-1] = [{**tuples[0][0], "id": len(rows)}, *tuples[0][1:]]
        with self.assertRaisesRegex(RuntimeError, "differs from source oracle"):
            checked_luci_include_sites(decoded, stage, files, rows)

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
