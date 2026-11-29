import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.full_tree_candidates import SelectorError, git, tree
from tools.luci_event_policy import (POLICY_BY_REPOSITORY, policy_for,
                                     verify_luci_policy_migration)


ROOT = Path(__file__).resolve().parents[1]
V06 = json.loads((ROOT / "docs/current-corpus-source-v0.6.json").read_text())
V08_PATH = ROOT / "docs/current-corpus-source-v0.8-luci.json"


class LuciEventPolicyTests(unittest.TestCase):
    def test_repository_mapping_keeps_openwrt_on_v06_and_luci_on_v08(self):
        self.assertEqual(POLICY_BY_REPOSITORY["openwrt"]["schema"], V06["schema"])
        self.assertEqual(POLICY_BY_REPOSITORY["luci"]["schema"],
                         "mvp-bounded-corpus-v0.8-luci-event")
        path, raw, policy, digest = policy_for("openwrt")
        self.assertEqual(path, ROOT / "docs/current-corpus-source-v0.6.json")
        self.assertEqual(policy, V06)
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        luci_path, luci_raw, luci_policy, luci_digest = policy_for("luci")
        self.assertEqual(luci_path, V08_PATH)
        self.assertEqual(luci_policy["schema"], "mvp-bounded-corpus-v0.8-luci-event")
        self.assertEqual(luci_digest, hashlib.sha256(luci_raw).hexdigest())
        self.assertEqual(len(luci_policy["selected"]), 132)
        self.assertEqual(len(luci_policy["excluded"]), 13)
        with self.assertRaisesRegex(SelectorError, "unsupported event repository"):
            policy_for("packages")
        with self.assertRaisesRegex(SelectorError, "unsupported event repository"):
            policy_for("unknown")

    def test_openwrt_null_migration_pin_is_safe_under_workflow_shell_e(self):
        script = r'''set -euo pipefail
migration_pin=$(python3 -B -m tools.luci_event_policy --migration-pin openwrt)
[[ -z "$migration_pin" ]]
printf 'continued\n'
'''
        result = subprocess.run(["bash", "-e", "-u", "-o", "pipefail", "-c", script],
                                cwd=ROOT, text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "continued\n")

    def test_real_selector_entrypoints_report_migration_error_without_traceback(self):
        with tempfile.TemporaryDirectory() as temp:
            checkout = Path(temp) / "source"
            checkout.mkdir()
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            for command in (
                    [sys.executable, "-B", "tools/full_tree_candidates.py"],
                    [sys.executable, "-B", "-m", "tools.full_tree_candidates"]):
                result = subprocess.run(
                    command + [str(V08_PATH), "luci", str(checkout),
                               V06["pins"]["luci"], "2969beb51d64bef71ac17351c8393c099f37082c",
                               str(Path(temp) / "inventory.json")],
                    cwd=ROOT, text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertIn("full-tree selector failed closed:", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def _fixture(self, root: Path):
        def run_git(*args):
            return subprocess.check_output(["git", "-C", str(root), *args],
                                           text=True, stderr=subprocess.PIPE).strip()

        subprocess.run(["git", "init", "-q", str(root)], check=True)
        run_git("config", "user.email", "fixture@example.invalid")
        run_git("config", "user.name", "Fixture")

        old_source = root / "modules/luci-base/ucode/old.uc"
        old_recipe = root / "modules/luci-base/Makefile"
        old_source.parent.mkdir(parents=True)
        old_source.write_bytes(b"let old_value = 1;\n")
        old_recipe.write_bytes(b"PKG_RELEASE:=1\n")
        run_git("add", ".")
        run_git("commit", "-qm", "old policy source")
        old_commit = run_git("rev-parse", "HEAD")

        new_recipe = root / "plugins/luci-plugin-new/Makefile"
        new_source = root / "plugins/luci-plugin-new/ucode/new.uc"
        new_recipe.parent.mkdir(parents=True)
        new_source.parent.mkdir(parents=True)
        new_recipe.write_bytes(b"include ../../luci.mk\n")
        new_source.write_bytes(b"let new_value = 2;\n")
        old_recipe.write_bytes(b"PKG_RELEASE:=2\n")
        run_git("add", ".")
        run_git("commit", "-qm", "reviewed source head")
        new_commit = run_git("rev-parse", "HEAD")
        old_tree, new_tree = tree(root, old_commit), tree(root, new_commit)

        old_row = {
            "repo": "luci", "source_path": "modules/luci-base/ucode/old.uc",
            "source_commit": old_commit, "git_blob": old_tree["modules/luci-base/ucode/old.uc"]["git_blob"],
            "source_sha256": hashlib.sha256(old_source.read_bytes()).hexdigest(),
            "mode": "100644", "package_owner": "luci-base",
            "proposed_installed_path": "usr/share/ucode/luci/old.uc",
            "expected_route": {"classification": "plain", "reason": "ucode_extension"},
            "installed_bytes_verified": False,
        }
        previous = {
            "schema": "mvp-bounded-corpus-v0.6",
            "pins": {"luci": old_commit, "openwrt": "1" * 40, "packages": "2" * 40},
            "selected": [copy.deepcopy(old_row)], "excluded": [],
        }
        previous_raw = json.dumps(previous, sort_keys=True).encode()
        old_row.update(
            source_commit=new_commit,
            git_blob=new_tree["modules/luci-base/ucode/old.uc"]["git_blob"],
            source_sha256=hashlib.sha256(old_source.read_bytes()).hexdigest(),
            mode="100644",
        )
        added = {
            "repo": "luci", "source_path": "plugins/luci-plugin-new/ucode/new.uc",
            "source_commit": new_commit,
            "git_blob": new_tree["plugins/luci-plugin-new/ucode/new.uc"]["git_blob"],
            "source_sha256": hashlib.sha256(new_source.read_bytes()).hexdigest(),
            "mode": "100644", "package_owner": "luci-plugin-new",
            "proposed_installed_path": "usr/share/ucode/luci/new.uc",
            "expected_route": {"classification": "plain", "reason": "ucode_extension"},
            "installed_bytes_verified": False,
        }
        recipe_paths = ["modules/luci-base/Makefile", "plugins/luci-plugin-new/Makefile"]
        transitions = []
        for path in recipe_paths:
            before, after = old_tree.get(path), new_tree.get(path)
            convert = lambda entry: None if entry is None else {
                "mode": entry["mode"], "type": entry["kind"], "git_blob": entry["git_blob"]}
            transitions.append({"path": path, "from": convert(before), "to": convert(after)})
        policy = {
            "schema": "mvp-bounded-corpus-v0.8-luci-event",
            "pins": {"luci": new_commit, "openwrt": "1" * 40, "packages": "2" * 40},
            "selected": [old_row, added], "excluded": [], "retired_sources": [],
            "migration": {
                "from_policy_schema": previous["schema"],
                "from_policy_sha256": hashlib.sha256(previous_raw).hexdigest(),
                "from_luci_commit": old_commit, "from_luci_tree": git(root, "rev-parse", f"{old_commit}^{{tree}}"),
                "to_luci_commit": new_commit, "to_luci_tree": git(root, "rev-parse", f"{new_commit}^{{tree}}"),
                "recipe_root_basis": "union of selected owner roots in v0.6 and v0.8-luci policies, with shared include/build inputs",
                "recipe_transitions": transitions, "recipe_transition_count": 2,
                "new_owner_makefiles": [{
                    "path": "plugins/luci-plugin-new/Makefile", "mode": "100644",
                    "type": "blob", "git_blob": new_tree["plugins/luci-plugin-new/Makefile"]["git_blob"]}],
                "selected_additions": [copy.deepcopy(added)], "retired_sources": [],
            },
        }
        return policy, previous, previous_raw, old_commit, new_commit

    def test_real_migration_admission_accepts_exact_identities_and_recipe_set(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            root.mkdir()
            policy, previous, previous_raw, _old, _new = self._fixture(root)
            previous_sha = hashlib.sha256(previous_raw).hexdigest()
            expected = {V06["schema"]: previous_sha}
            with patch("tools.luci_event_policy.EXPECTED_MANIFESTS",
                       {**expected, V06["schema"]: previous_sha}):
                verify_luci_policy_migration(
                    policy, root, previous_policy=previous, previous_raw=previous_raw,
                    expected_transition_count=2, expected_new_owner_count=1,
                    expected_selected_total=2, expected_selected_luci=2,
                    expected_excluded_luci=0, expected_retired=0, expected_additions=1)

    def test_migration_rejects_wrong_source_blob_route_and_recipe_tuple(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            root.mkdir()
            policy, previous, previous_raw, *_ = self._fixture(root)
            previous_sha = hashlib.sha256(previous_raw).hexdigest()
            expected = {V06["schema"]: previous_sha}
            args = dict(previous_policy=previous, previous_raw=previous_raw,
                        expected_transition_count=2, expected_new_owner_count=1,
                        expected_selected_total=2, expected_selected_luci=2,
                        expected_excluded_luci=0, expected_retired=0,
                        expected_additions=1)
            with patch("tools.luci_event_policy.EXPECTED_MANIFESTS", expected):
                wrong_blob = copy.deepcopy(policy)
                wrong_blob["selected"][1]["git_blob"] = "0" * 40
                with self.assertRaisesRegex(SelectorError, "selected source tree identity"):
                    verify_luci_policy_migration(wrong_blob, root, **args)
                wrong_route = copy.deepcopy(policy)
                wrong_route["selected"][1]["expected_route"] = {
                    "classification": "markup", "reason": "ut_markup_extension"}
                with self.assertRaisesRegex(SelectorError, "source hash/route"):
                    verify_luci_policy_migration(wrong_route, root, **args)
                wrong_transition = copy.deepcopy(policy)
                wrong_transition["migration"]["recipe_transitions"][0]["to"]["git_blob"] = "0" * 40
                with self.assertRaisesRegex(SelectorError, "recipe transition set"):
                    verify_luci_policy_migration(wrong_transition, root, **args)


if __name__ == "__main__":
    unittest.main()
