import json
import re
import unittest
from pathlib import Path

from tools.event_corpus_manifest import source_route
from tools.full_tree_candidates import SelectorError


ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "docs/luci-event-policy-delta-v0.1.json").read_text())


class LuciEventPolicyDeltaTests(unittest.TestCase):
    CANDIDATES = {
        "applications/luci-app-sfp-info/root/usr/share/rpcd/ucode/sfp-info.uc",
        "applications/luci-app-strongswan-swanctl/root/usr/share/rpcd/ucode/luci.swanctl",
        "modules/luci-base/ucode/authplugins.uc",
        "modules/luci-base/ucode/luciplugins.uc",
        "modules/luci-mod-dashboard/root/usr/share/ucode/luci/dashboard/temperature.uc",
        "plugins/luci-plugin-2fa/root/usr/libexec/generate_otp.uc",
        "plugins/luci-plugin-2fa/root/usr/share/ucode/luci/plugins/auth/login/bb4ea47fcffb44ec9bb3d3673c9b4ed2.uc",
        "plugins/luci-plugin-auth-example/ucode/plugins/auth/login/d0ecde1b009d44ff82faa8b0ff219cef.uc",
        "plugins/luci-plugin-csp/ucode/plugins/http/headers/c0ffee2cf63e160c091224d95d69cdff.uc",
        "plugins/luci-plugin-examples/ucode/plugins/http/headers/0aef1fa8f9a045bdaf51a35ce99eb5c5.uc",
        "plugins/luci-plugin-examples/ucode/plugins/http/headers/263fe72d7e834fa99a82639ed0d9e3bd.uc",
        "protocols/luci-proto-batman-adv/root/usr/share/rpcd/ucode/luci.batadv",
        "protocols/luci-proto-openvpn/root/usr/share/rpcd/ucode/luci.openvpn.uc",
    }
    RECIPE_INPUTS = {
        "applications/luci-app-ddns/Makefile",
        "applications/luci-app-tailscale-community/Makefile",
        "applications/luci-app-sfp-info/Makefile",
        "luci.mk",
        "modules/luci-base/Makefile",
        "modules/luci-mod-dashboard/Makefile",
        "modules/luci-mod-status/Makefile",
        "plugins/luci-plugin-2fa/Makefile",
        "plugins/luci-plugin-auth-example/Makefile",
        "plugins/luci-plugin-csp/Makefile",
        "plugins/luci-plugin-examples/Makefile",
        "protocols/luci-proto-openvpn/Makefile",
        "themes/luci-theme-bootstrap/Makefile",
        "themes/luci-theme-footstrap/Makefile",
        "themes/luci-theme-material/Makefile",
        "themes/luci-theme-openwrt-2020/Makefile",
        "themes/luci-theme-openwrt/Makefile",
    }

    def test_pinned_delta_has_exact_disposition_counts(self):
        self.assertEqual(POLICY["schema"], "mvp-luci-event-policy-delta-v0.1")
        self.assertIn("proposal", POLICY["status"])
        self.assertEqual(POLICY["counts"], {
            "new_selected_source_projections": 13,
            "retired_missing_baseline_identities": 9,
            "new_excluded": 0,
            "unsupported": 0,
            "reviewed_recipe_transitions": 17,
        })
        self.assertEqual(len(POLICY["selected_additions"]), 13)
        self.assertEqual(len(POLICY["retired_identities"]), 9)
        self.assertEqual(POLICY["resulting_luci_inventory"], {
            "selected": 69,
            "excluded": 4,
            "candidate_paths": 73,
            "unreviewed": 0,
            "missing_baseline_identities": 0,
        })

    def test_candidate_identities_and_routes_are_bounded(self):
        rows = POLICY["selected_additions"]
        paths = [row["source_path"] for row in rows]
        destinations = [row["proposed_installed_path"] for row in rows]
        self.assertEqual(len(paths), len(set(paths)))
        self.assertEqual(set(paths), self.CANDIDATES)
        self.assertEqual(len(destinations), len(set(destinations)))
        self.assertTrue(all(row["repo"] == "luci" for row in rows))
        self.assertTrue(all(row["source_commit"] == POLICY["provenance"]["source_head"]
                            for row in rows))
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{40}", row["git_blob"])
                            and re.fullmatch(r"[0-9a-f]{64}", row["source_sha256"])
                            for row in rows))
        routes = [row["expected_route"]["reason"] for row in rows]
        self.assertEqual(routes.count("rpcd_raw_mode_full_path"), 4)
        self.assertEqual(routes.count("ucode_extension"), 8)
        self.assertEqual(routes.count("ucode_shebang"), 1)
        self.assertTrue(all(row["installed_bytes_verified"] is False for row in rows))

    def test_retired_missing_identities_are_not_exclusions_or_new_sources(self):
        rows = POLICY["retired_identities"]
        new_paths = {row["source_path"] for row in POLICY["selected_additions"]}
        old_paths = [row["source_path"] for row in rows]
        self.assertEqual(len(old_paths), len(set(old_paths)))
        self.assertFalse(new_paths.intersection(old_paths))
        self.assertTrue(all(row["decision"] == "retired_missing_source_identity"
                            for row in rows))
        self.assertEqual(sum("single-use partials" in row["reason"] for row in rows), 5)
        self.assertEqual(sum("d5d31d83" in row["reason"] for row in rows), 2)
        self.assertEqual(sum("59b4e336" in row["reason"] for row in rows), 2)

    def test_recipe_delta_is_exact_and_utmin_stays_unresolved(self):
        rows = POLICY["recipe_inputs"]
        paths = {row["path"] for row in rows}
        self.assertEqual(len(rows), 17)
        self.assertEqual(paths, self.RECIPE_INPUTS)
        self.assertIn("luci.mk", paths)
        luci_mk = next(row for row in rows if row["path"] == "luci.mk")
        self.assertIn("UtMin", luci_mk["disposition"])
        self.assertIn("installed template bytes remain unverified", luci_mk["disposition"])
        self.assertTrue(any(row["source_entry"] is None for row in rows))
        self.assertTrue(all(row["from_policy_pin"] ==
                            "b2e0be4b46ec0fd43394c081fa7c50657af14011"
                            for row in rows))

    def test_route_boundary_and_near_miss_controls(self):
        self.assertEqual(source_route(
            "protocols/luci-proto-batman-adv/root/usr/share/rpcd/ucode/luci.batadv",
            "usr/share/rpcd/ucode/luci.batadv", b"not inspected by this control\n"),
            {"classification": "plain", "reason": "rpcd_raw_mode_full_path"})
        with self.assertRaises(SelectorError):
            source_route(
                "protocols/luci-proto-batman-adv/root/usr/share/rpcd/ucode/luci.batadv",
                "usr/share/rpcd/other/luci.batadv", b"not inspected by this control\n")
        self.assertEqual(source_route(
            "fixtures/template.uc", "usr/share/ucode/luci/template.uc", b"{% if x %}\n"),
            {"classification": "markup", "reason": "markup_tag_content"})
        self.assertEqual(source_route(
            "fixtures/plain.uc", "usr/share/ucode/luci/plain.uc", b"# ordinary Ucode\n"),
            {"classification": "plain", "reason": "ucode_extension"})


if __name__ == "__main__":
    unittest.main()
