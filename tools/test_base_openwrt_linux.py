import tempfile
import unittest
from pathlib import Path

from tools.base_openwrt_linux import PROFILES, ROOT, read_profile, safe_path


class BaseOpenWrtTests(unittest.TestCase):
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

    def test_manifest_mutation_fails_before_staging(self):
        original = ROOT / "docs/openwrt-base-only-manifest.json"
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_bytes(original.read_bytes() + b" ")
            with self.assertRaisesRegex(RuntimeError, "manifest digest drift"):
                read_profile(manifest)

    def test_stage_paths_are_relative_and_canonical(self):
        for value in ("../outside", "/tmp/abs", "foo/../bar", "foo//bar", "."):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "invalid"):
                safe_path(value)
