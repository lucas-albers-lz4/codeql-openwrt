"""Controls for source-derived event corpus oracle construction."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import event_corpus_manifest as generator
from tools.event_corpus_manifest import (POLICY_SHA256, build, changed_paths,
                                         event_policy_for, relevant_recipe_changes,
                                         source_route)
from tools.full_tree_candidates import SelectorError


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


class EventCorpusManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "source"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        for key, value in (("user.email", "test@example.invalid"),
                           ("user.name", "Event Manifest Test")):
            subprocess.run(["git", "-C", self.repo, "config", key, value], check=True)
        self.selected = "package/example/files/scan.uc"
        self.excluded = "package/example/tests/fixture.uc"
        self.put(self.selected, b"return 1\n")
        self.put(self.excluded, b"excluded\n")
        self.commit()
        self.base = git(self.repo, "rev-parse", "HEAD")
        self.put(self.selected, b"return 2\n")
        self.commit()
        self.head = git(self.repo, "rev-parse", "HEAD")
        self.tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        self.policy = {
            "schema": "mvp-bounded-corpus-v0.6",
            "pins": {"openwrt": self.base, "luci": "a" * 40, "packages": "b" * 40},
            "selected": [{"repo": "openwrt", "source_path": self.selected,
                          "source_commit": self.base,
                          "proposed_installed_path": "usr/share/ucode/scan.uc",
                          "expected_route": {"classification": "plain", "reason": "ucode_extension"},
                          "source_sha256": hashlib.sha256(b"return 1\n").hexdigest(),
                          "prior_local_extraction": "old observation",
                          "git_blob": git(self.repo, "rev-parse", f"{self.base}:{self.selected}")}],
            "excluded": [{"repo": "openwrt", "source_path": self.excluded,
                          "source_commit": self.base,
                          "sha256": hashlib.sha256(b"excluded\n").hexdigest(),
                          "git_blob": git(self.repo, "rev-parse", f"{self.base}:{self.excluded}")}],
            "counts": {"selected": 1, "route_classes": {"plain": 1}},
        }
        self.receipt = {"status": "identities_resolved_only", "repository": "openwrt",
                        "pr_number": 17, "base": {"commit": self.base,
                                                     "tree": git(self.repo, "rev-parse", f"{self.base}^{{tree}}")},
                        "source": {"commit": self.head, "tree": self.tree}}
        entries = []
        for path, status, events in ((self.selected, "selected", ["selected_content_changed_scan_eligible"]),
                                     (self.excluded, "excluded", [])):
            contents = (self.repo / path).read_bytes()
            entries.append({"source_path": path, "status": status, "events": events,
                            "head": {"source_path": path,
                                     "git_blob": git(self.repo, "rev-parse", f"{self.head}:{path}"),
                                     "sha256": hashlib.sha256(contents).hexdigest()}})
        self.inventory = {"status": "inventory_ready", "fail_closed": False,
                          "repository": "openwrt", "base_commit": self.base,
                          "base_tree": git(self.repo, "rev-parse", f"{self.base}^{{tree}}"),
                          "head_commit": self.head, "head_tree": self.tree,
                          "policy_sha256": POLICY_SHA256, "events": entries}

    def tearDown(self):
        self.temp.cleanup()

    def put(self, path: str, data: bytes):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def commit(self):
        subprocess.run(["git", "-C", self.repo, "add", "-A"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "fixture"], check=True)

    def test_selected_edit_refreshes_exact_source_identity(self):
        result = build(self.policy, self.receipt, self.inventory, self.repo)
        row = result["selected"][0]
        self.assertEqual(row["source_commit"], self.head)
        self.assertEqual(row["source_sha256"], hashlib.sha256(b"return 2\n").hexdigest())
        self.assertEqual(row["git_blob"], git(self.repo, "rev-parse", f"{self.head}:{self.selected}"))
        self.assertEqual(result["pins"]["openwrt"], self.head)
        self.assertEqual(result["event"]["base_tree"], self.receipt["base"]["tree"])
        self.assertEqual(result["event"]["head_tree"], self.tree)
        self.assertEqual(result["excluded"][0]["source_commit"], self.head)
        self.assertNotIn("prior_local_extraction", row)
        self.assertNotIn("plain_route_observed", result["counts"])

    def test_route_precedence_controls(self):
        self.assertEqual(source_route("x.ut", "usr/share/ucode/x.ut", b"return 1\n"),
                         {"classification": "markup", "reason": "ut_markup_extension"})
        self.assertEqual(source_route("x.uc", "usr/share/rpcd/ucode/x.uc", b"{% tag %}\n"),
                         {"classification": "plain", "reason": "rpcd_raw_mode_full_path"})
        self.assertEqual(source_route("x.uc", "usr/share/ucode/x.uc", b"#!/usr/bin/env -S ucode -f\n{% tag %}\n"),
                         {"classification": "plain", "reason": "ucode_shebang"})
        self.assertEqual(source_route("x.uc", "usr/share/ucode/x.uc", b"{{ markup }}\n"),
                         {"classification": "markup", "reason": "markup_tag_content"})
        self.assertEqual(source_route("x.uc", "usr/share/ucode/x.uc", b"return 1\r{{ not_a_new_line }}\n"),
                         {"classification": "plain", "reason": "ucode_extension"})
        self.assertEqual(source_route("x.uc", "usr/share/ucode/x.uc", "return 1\u0085{{ not_a_new_line }}\n".encode()),
                         {"classification": "plain", "reason": "ucode_extension"})
        self.assertEqual(source_route("x.uc", "usr/share/ucode/x.uc", b"\x1c{{ not_rust_whitespace }}\n"),
                         {"classification": "plain", "reason": "ucode_extension"})
        self.assertEqual(source_route("source.uc", "usr/share/ucode/staged.ut", b"return 1\n"),
                         {"classification": "markup", "reason": "ut_markup_extension"})

    def test_inventory_identity_and_content_tampering_rejected(self):
        receipt = json.loads(json.dumps(self.receipt))
        receipt["base"]["tree"] = "0" * 40
        with self.assertRaisesRegex(SelectorError, "identities differ"):
            build(self.policy, receipt, self.inventory, self.repo)
        bad = json.loads(json.dumps(self.inventory))
        bad["base_tree"] = "0" * 40
        with self.assertRaisesRegex(SelectorError, "identities differ"):
            build(self.policy, self.receipt, bad, self.repo)
        bad = json.loads(json.dumps(self.inventory))
        bad["head_tree"] = "0" * 40
        with self.assertRaisesRegex(SelectorError, "identities differ"):
            build(self.policy, self.receipt, bad, self.repo)
        bad = json.loads(json.dumps(self.inventory))
        bad["events"][0]["head"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(SelectorError, "blob/content mismatch"):
            build(self.policy, self.receipt, bad, self.repo)

    def test_unreviewed_and_removed_candidates_rejected(self):
        for mutation in ("unreviewed", "candidate_removed_or_signal_lost"):
            bad = json.loads(json.dumps(self.inventory))
            if mutation == "unreviewed":
                bad["events"][0]["status"] = "unreviewed"
            else:
                bad["events"][0]["events"] = [mutation]
            with self.assertRaisesRegex(SelectorError, "needs review"):
                build(self.policy, self.receipt, bad, self.repo)

    def test_changed_route_rejected_before_extraction(self):
        bad = json.loads(json.dumps(self.policy))
        bad["selected"][0]["expected_route"] = {"classification": "markup",
                                                   "reason": "markup_tag_content"}
        with self.assertRaisesRegex(SelectorError, "source route changed"):
            build(bad, self.receipt, self.inventory, self.repo)

    def test_selected_owner_recipe_drift_is_separate_from_unrelated_recipe(self):
        paths = ["package/example/Makefile", "package/other/Makefile",
                 "include/package.mk", "package/example/files/readme.txt"]
        self.assertEqual(relevant_recipe_changes(self.policy, "openwrt", paths),
                         ["include/package.mk", "package/example/Makefile"])
        self.put("package/example/Makefile", b"# changed install rule\n")
        self.commit()
        new_head = git(self.repo, "rev-parse", "HEAD")
        self.receipt["source"] = {"commit": new_head,
                                  "tree": git(self.repo, "rev-parse", "HEAD^{tree}")}
        self.inventory["head_commit"] = new_head
        self.inventory["head_tree"] = self.receipt["source"]["tree"]
        with self.assertRaisesRegex(SelectorError, "reviewed recipe/config input changed"):
            build(self.policy, self.receipt, self.inventory, self.repo)

    def test_exact_reviewed_recipe_transitions_and_fail_closed_controls(self):
        policy = json.loads(json.dumps(self.policy))
        policy["pins"]["openwrt"] = generator.OPENWRT_RECIPE_BASE
        pairs = {
            "include/target.mk": ("c17c56d4ac87df8af27ed001bdd4af2f0bbfea0f", "d801e5d7cd99ba4eb8d9b9e3f37804c030b56239"),
            "include/image.mk": ("dbb355e0e01c595c17bf5e12942ff8855c96c755", "28e18ca318f386d9b9389090b4fb299ce61b7b8c"),
            "include/rootfs.mk": ("f1840e972a325d81e08e584af95fcbd73c9bc892", "081c7641b209f2056c563dd9f967645d183c00df"),
            "include/rust-values.mk": ("7493c0d9e8e66d712212fbaae6631d7773012305", "dbd015a3df192efcc3216ba5d85f3bd0153c55b2"),
            "include/toplevel.mk": ("a8a57647f9a91e7ecd2c27103d14b96beec44a28", "c92366b9a6fbd204bd9b5e4125e587d593a4080a"),
            "package/base-files/Makefile": ("910a3daa3fa545453e72423b463c1781078d9e8b", "19451a6a7e5b9f44d9f6c8259e18afaf09a08a9e"),
            "package/boot/uboot-tools/Makefile": ("0219fc25f28806e9fa8968c876f49e441ba5c695", "11d8064dc271a9fc76401fed0b2bda6503e31d98"),
            "package/network/services/hostapd/Makefile": ("b54dfa99b80c5ec1dda48d44c9be54734829a914", "827f6c2ca053bca3f9094211ba055633fb7343c6"),
        }
        self.assertEqual(generator.OPENWRT_REVIEWED_RECIPE_BLOBS, pairs)
        paths = list(pairs)
        base = {p: ("100644", "blob", pair[0]) for p, pair in pairs.items()}
        head = {p: ("100644", "blob", pair[1]) for p, pair in pairs.items()}
        # Include the three selected-owner roots so every listed path qualifies.
        for owner in ("package/base-files", "package/boot/uboot-tools", "package/network/services/hostapd"):
            policy["selected"].append({"repo": "openwrt", "source_path": owner + "/files/a.uc"})
        rejected, reviewed = generator.unreviewed_recipe_changes(policy, "openwrt", paths, base, head)
        self.assertEqual(rejected, [])
        self.assertEqual(reviewed, sorted(paths))
        for path in paths:
            for mutation in (("100755", "blob", pairs[path][1]),
                             ("100644", "blob", "0" * 40), None):
                changed = dict(head)
                changed[path] = mutation
                rejected, _ = generator.unreviewed_recipe_changes(policy, "openwrt", paths, base, changed)
                self.assertEqual(rejected, [path])
        extra = "include/new.mk"
        rejected, _ = generator.unreviewed_recipe_changes(policy, "openwrt", paths + [extra], base, head)
        self.assertEqual(rejected, [extra])
        policy["pins"]["openwrt"] = "0" * 40
        rejected, reviewed = generator.unreviewed_recipe_changes(policy, "openwrt", paths, base, head)
        self.assertEqual(rejected, sorted(paths))
        self.assertEqual(reviewed, [])

    def test_luci_sfp_recipe_transition_requires_exact_policy_and_entries(self):
        path = "applications/luci-app-sfp-info/Makefile"
        old = "11af235c616c603a3a02a5968d88ee715f9234af"
        new = "b056e6c1dc55ffb59c7b9bf3dd9435f73c553481"
        self.assertEqual(generator.LUCI_REVIEWED_RECIPE_BLOBS, {path: (old, new)})
        policy = {
            "pins": {"luci": generator.LUCI_RECIPE_BASE},
            "selected": [{"repo": "luci", "source_path":
                          "applications/luci-app-sfp-info/root/usr/share/rpcd/ucode/sfp-info.uc"}],
        }
        base = {path: ("100644", "blob", old)}
        head = {path: ("100644", "blob", new)}
        self.assertEqual(
            generator.unreviewed_recipe_changes(policy, "luci", [path], base, head),
            ([], [path]))
        for changed in (
            ("100755", "blob", new),
            ("100644", "blob", "0" * 40),
            ("160000", "commit", new),
            None,
        ):
            self.assertEqual(
                generator.unreviewed_recipe_changes(policy, "luci", [path], base,
                                                    {path: changed}),
                ([path], []))
        wrong_pin = {**policy, "pins": {"luci": "0" * 40}}
        self.assertEqual(
            generator.unreviewed_recipe_changes(wrong_pin, "luci", [path], base, head),
            ([path], []))
        self.assertEqual(
            generator.unreviewed_recipe_changes(
                policy, "luci", [path, "applications/luci-app-sfp-info/new.mk"],
                base, head),
            (["applications/luci-app-sfp-info/new.mk"], [path]))

    def test_build_checks_full_tree_entries_and_records_reviewed_transition(self):
        # Independent expected entries: do not derive the oracle from the admission table.
        pairs = {
            "include/image.mk": ("dbb355e0e01c595c17bf5e12942ff8855c96c755", "28e18ca318f386d9b9389090b4fb299ce61b7b8c"),
            "include/rootfs.mk": ("f1840e972a325d81e08e584af95fcbd73c9bc892", "081c7641b209f2056c563dd9f967645d183c00df"),
            "include/rust-values.mk": ("7493c0d9e8e66d712212fbaae6631d7773012305", "dbd015a3df192efcc3216ba5d85f3bd0153c55b2"),
        }
        with patch.object(generator, "OPENWRT_RECIPE_BASE", self.base):
            def run(base, head):
                with patch.object(generator, "git_tree_entries", side_effect=[base, head]):
                    return build(self.policy, self.receipt, self.inventory, self.repo)
            for path, (old_blob, new_blob) in pairs.items():
                old, new = ("100644", "blob", old_blob), ("100644", "blob", new_blob)
                with self.subTest(path=path):
                    self.assertEqual(run({path: old}, {path: new})["event"]["reviewed_recipe_transitions"], [path])
                    with self.assertRaisesRegex(SelectorError, "include/new.mk"):
                        run({path: old}, {path: new, "include/new.mk": ("100644", "blob", "1" * 40)})
                    with patch.dict(generator.OPENWRT_REVIEWED_RECIPE_BLOBS, {path: None}):
                        with self.assertRaisesRegex(SelectorError, "reviewed recipe/config input changed"):
                            run({path: old}, {path: new})
                    for before, after in [(old, ("100755", "blob", new_blob)),
                                          (old, ("160000", "commit", new_blob)),
                                          (old, ("100644", "blob", "0" * 40)), (old, None),
                                          (("100755", "blob", old_blob), new)]:
                        with self.assertRaisesRegex(SelectorError, "reviewed recipe/config input changed"):
                            run({path: before}, {path: after})

    def test_recipe_rename_exposes_old_and_new_paths(self):
        self.put("package/example/Makefile", b"# owner recipe\n")
        self.commit()
        before = git(self.repo, "rev-parse", "HEAD")
        (self.repo / "package/other").mkdir(parents=True)
        (self.repo / "package/example/Makefile").rename(self.repo / "package/other/README")
        self.commit()
        after = git(self.repo, "rev-parse", "HEAD")
        paths = changed_paths(self.repo, before, after)
        self.assertEqual(paths, ["package/example/Makefile", "package/other/README"])
        self.assertEqual(relevant_recipe_changes(self.policy, "openwrt", paths),
                         ["package/example/Makefile"])

    def test_recipe_change_before_pr_base_still_requires_review(self):
        self.put("package/example/Makefile", b"# recipe changed before PR base\n")
        self.commit()
        pr_base = git(self.repo, "rev-parse", "HEAD")
        self.put(self.selected, b"return 3\n")
        self.commit()
        head = git(self.repo, "rev-parse", "HEAD")
        self.receipt["base"]["commit"] = pr_base
        self.receipt["base"]["tree"] = git(self.repo, "rev-parse", f"{pr_base}^{{tree}}")
        self.receipt["source"] = {"commit": head,
                                  "tree": git(self.repo, "rev-parse", "HEAD^{tree}")}
        self.inventory["base_commit"] = pr_base
        self.inventory["base_tree"] = self.receipt["base"]["tree"]
        self.inventory["head_commit"] = head
        self.inventory["head_tree"] = self.receipt["source"]["tree"]
        self.inventory["events"][0]["head"]["git_blob"] = git(
            self.repo, "rev-parse", f"{head}:{self.selected}")
        self.inventory["events"][0]["head"]["sha256"] = hashlib.sha256(b"return 3\n").hexdigest()
        with self.assertRaisesRegex(SelectorError, "reviewed recipe/config input changed"):
            build(self.policy, self.receipt, self.inventory, self.repo)

    def test_cli_pins_policy_and_rechecks_candidate_report(self):
        root = Path(self.temp.name)
        policy_path, receipt_path = root / "copied-policy.json", root / "receipt.json"
        inventory_path, output_path = root / "inventory.json", root / "out.json"
        policy_bytes = json.dumps(self.policy).encode()
        policy_digest = hashlib.sha256(policy_bytes).hexdigest()
        self.inventory["policy_sha256"] = policy_digest
        policy_path.write_bytes(policy_bytes)
        receipt_path.write_text(json.dumps(self.receipt))
        inventory_path.write_text(json.dumps(self.inventory))
        arguments = ["event_corpus_manifest.py", str(policy_path), str(receipt_path),
                     str(inventory_path), str(self.repo), str(output_path)]
        with patch.object(generator, "event_policy_for", return_value=(root / "canonical.json", policy_bytes, self.policy, policy_digest)), \
             patch.object(generator, "EXPECTED_MANIFESTS", {**generator.EXPECTED_MANIFESTS, self.policy["schema"]: policy_digest}), \
             patch.object(generator, "compare", return_value=self.inventory), \
             patch("sys.argv", arguments):
            self.assertEqual(generator.main(), 0)
        output = json.loads(output_path.read_text())
        self.assertEqual(output["event"]["candidate_inventory_sha256"],
                         hashlib.sha256(inventory_path.read_bytes()).hexdigest())
        output_path.unlink()
        with patch.object(generator, "event_policy_for", side_effect=SelectorError("frozen v0.6 event policy digest drift")), \
             patch.object(generator, "EXPECTED_MANIFESTS", {**generator.EXPECTED_MANIFESTS, self.policy["schema"]: "0" * 64}), \
             patch.object(generator, "compare", return_value=self.inventory), \
             patch("sys.argv", arguments):
            self.assertEqual(generator.main(), 2)
        self.assertFalse(output_path.exists())
        changed = json.loads(inventory_path.read_text())
        changed["head_candidate_count"] = 999
        inventory_path.write_text(json.dumps(changed))
        with patch.object(generator, "event_policy_for", return_value=(root / "canonical.json", policy_bytes, self.policy, policy_digest)), \
             patch.object(generator, "EXPECTED_MANIFESTS", {**generator.EXPECTED_MANIFESTS, self.policy["schema"]: policy_digest}), \
             patch.object(generator, "compare", return_value=self.inventory), \
             patch("sys.argv", arguments):
            self.assertEqual(generator.main(), 2)
        self.assertFalse(output_path.exists())

    def test_pr_event_policy_for_luci_is_exact_v06_and_rejects_v05_substitution(self):
        _path, raw, policy, digest = event_policy_for("luci")
        self.assertEqual(policy["schema"], "mvp-bounded-corpus-v0.6")
        self.assertEqual(digest, POLICY_SHA256)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), POLICY_SHA256)
        root = Path(self.temp.name) / "consumer-copy"
        docs = root / "docs"
        docs.mkdir(parents=True)
        (docs / "current-corpus-source-v0.6.json").write_bytes(
            (Path(__file__).resolve().parents[1] /
             "docs/current-corpus-source-v0.5.json").read_bytes())
        with patch.object(generator, "ROOT", root):
            with self.assertRaisesRegex(SelectorError, "digest drift"):
                event_policy_for("luci")


if __name__ == "__main__":
    unittest.main()
