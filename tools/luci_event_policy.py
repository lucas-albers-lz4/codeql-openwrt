"""Repository-scoped, digest-pinned policies for incoming/default-tip events."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys

from tools.full_tree_candidates import EXPECTED_MANIFESTS, SelectorError, blob_contents, git, tree


ROOT = Path(__file__).resolve().parents[1]
POLICY_BY_REPOSITORY = {
    "openwrt": {
        "schema": "mvp-bounded-corpus-v0.6",
        "path": ROOT / "docs/current-corpus-source-v0.6.json",
        "sha256": "9c004ed477665f6567a071eac45051445c61019af927bfa4e51bae4c50ebd490",
    },
    "luci": {
        "schema": "mvp-bounded-corpus-v0.8-luci-event",
        "path": ROOT / "docs/current-corpus-source-v0.8-luci.json",
        "sha256": "4aa6689fbd03ea414487e29adf0d818ed9e78747cf3f4f17ec6404de54d54441",
    },
}
V06_SCHEMA = "mvp-bounded-corpus-v0.6"
V06_PATH = ROOT / "docs/current-corpus-source-v0.6.json"
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def policy_for(repository: str) -> tuple[Path, bytes, dict, str]:
    """Return the only admitted policy for an upstream event repository."""
    entry = POLICY_BY_REPOSITORY.get(repository)
    if entry is None:
        raise SelectorError(f"unsupported event repository policy: {repository}")
    path = entry["path"]
    raw = path.read_bytes()
    expected = entry["sha256"]
    digest = hashlib.sha256(raw).hexdigest()
    selector_digest = EXPECTED_MANIFESTS.get(entry["schema"])
    if digest != expected or (selector_digest is not None and digest != selector_digest):
        raise SelectorError(f"{entry['schema']} policy digest mismatch")
    policy = json.loads(raw)
    if policy.get("schema") != entry["schema"]:
        raise SelectorError("repository policy schema mismatch")
    if set(policy.get("pins", {})) != {"luci", "openwrt", "packages"}:
        raise SelectorError("repository policy must pin exactly luci/openwrt/packages")
    return path, raw, policy, digest


def _entry(tree_entries: dict, path: str) -> dict | None:
    entry = tree_entries.get(path)
    if entry is None:
        return None
    return {"mode": entry["mode"], "type": entry["kind"],
            "git_blob": entry["git_blob"]}


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise SelectorError(message)


def verify_luci_policy_migration(policy: dict, checkout: Path, *,
                                 previous_policy: dict | None = None,
                                 previous_raw: bytes | None = None,
                                 expected_transition_count: int = 17,
                                 expected_new_owner_count: int = 6,
                                 expected_selected_total: int = 132,
                                 expected_selected_luci: int = 69,
                                 expected_excluded_luci: int = 4,
                                 expected_retired: int = 9,
                                 expected_additions: int = 13) -> None:
    """Verify the LuCI policy migration against exact old and new source trees.

    ``previous_policy`` and ``previous_raw`` are injectable only so focused
    tests can exercise this verifier with a small temporary Git repository.
    Production callers always load the immutable v0.6 file from this checkout.
    """
    if policy.get("schema") != "mvp-bounded-corpus-v0.8-luci-event":
        return
    if previous_policy is None or previous_raw is None:
        previous_raw = V06_PATH.read_bytes()
        previous_policy = json.loads(previous_raw)
    migration = policy.get("migration")
    _check(isinstance(migration, dict), "LuCI policy migration record missing")
    previous_digest = hashlib.sha256(previous_raw).hexdigest()
    _check(previous_policy.get("schema") == V06_SCHEMA and
           migration.get("from_policy_schema") == V06_SCHEMA and
           migration.get("from_policy_sha256") == previous_digest ==
           EXPECTED_MANIFESTS.get(V06_SCHEMA),
           "LuCI migration is not bound to frozen v0.6 bytes")

    from_commit = migration.get("from_luci_commit")
    to_commit = migration.get("to_luci_commit")
    pins = policy.get("pins", {})
    _check(isinstance(from_commit, str) and HEX40.fullmatch(from_commit) and
           isinstance(to_commit, str) and HEX40.fullmatch(to_commit) and
           pins.get("luci") == to_commit and
           previous_policy.get("pins", {}).get("luci") == from_commit and
           policy.get("pins", {}).get("openwrt") == previous_policy["pins"]["openwrt"] and
           policy.get("pins", {}).get("packages") == previous_policy["pins"]["packages"],
           "LuCI migration repository pins differ")

    from_tree = tree(checkout, from_commit)
    to_tree = tree(checkout, to_commit)
    _check(git(checkout, "rev-parse", f"{from_commit}^{{tree}}") ==
           migration.get("from_luci_tree") and
           git(checkout, "rev-parse", f"{to_commit}^{{tree}}") ==
           migration.get("to_luci_tree"), "LuCI migration tree identity differs")

    # Recipe scope uses the union so additions and departures are both visible.
    from tools.event_corpus_manifest import relevant_recipe_changes, source_route

    old_luci_rows = [row for row in previous_policy["selected"] if row["repo"] == "luci"]
    new_luci_rows = [row for row in policy["selected"] if row["repo"] == "luci"]
    union_policy = {"selected": old_luci_rows + new_luci_rows}
    changed = sorted(path for path in from_tree.keys() | to_tree.keys()
                     if from_tree.get(path) != to_tree.get(path))
    relevant = relevant_recipe_changes(union_policy, "luci", changed)
    expected_transitions = [
        {"path": path, "from": _entry(from_tree, path), "to": _entry(to_tree, path)}
        for path in relevant
    ]
    recorded = migration.get("recipe_transitions")
    _check(isinstance(recorded, list) and recorded == expected_transitions and
           migration.get("recipe_transition_count") == len(relevant) == expected_transition_count,
           "LuCI migration recipe transition set differs")
    _check(migration.get("recipe_root_basis") ==
           "union of selected owner roots in v0.6 and v0.8-luci policies, with shared include/build inputs",
           "LuCI migration recipe root scope differs")
    expected_new_owners = [
        {"path": path, "mode": "100644", "type": "blob",
         "git_blob": to_tree[path]["git_blob"]}
        for path in sorted(relevant)
        if path.endswith("/Makefile") and path not in from_tree and path in to_tree
    ]
    _check(migration.get("new_owner_makefiles") == expected_new_owners and
           len(expected_new_owners) == expected_new_owner_count,
           "LuCI new owner Makefile identities differ")

    selected_luci = [row for row in policy["selected"] if row["repo"] == "luci"]
    previous_selected = {row["source_path"]: row for row in previous_policy["selected"]
                         if row["repo"] == "luci"}
    excluded_luci = [row for row in policy["excluded"] if row["repo"] == "luci"]
    retired_rows = policy.get("retired_sources", [])
    _check(len(policy["selected"]) == expected_selected_total and
           len(selected_luci) == expected_selected_luci and
           len(excluded_luci) == expected_excluded_luci and
           len(retired_rows) == expected_retired and
           len({row["source_path"] for row in selected_luci}) == expected_selected_luci,
           "LuCI policy census differs")
    _check(migration.get("retired_sources") == retired_rows,
           "LuCI retired identities are not migration-bound")
    retired_paths = {row["source_path"] for row in retired_rows}
    _check(retired_paths == set(previous_selected) -
           {row["source_path"] for row in selected_luci},
           "LuCI retired source identities differ from v0.6 carry-forward")
    added_rows = migration.get("selected_additions")
    old_paths = set(previous_selected)
    added_paths = {row["source_path"] for row in new_luci_rows} - old_paths
    _check(isinstance(added_rows, list) and len(added_rows) == expected_additions and
           {row["source_path"] for row in added_rows} == added_paths and
           len(added_paths) == expected_additions,
           "LuCI selected additions differ from v0.6 carry-forward")
    _check({row["source_path"]: row for row in policy["selected"] if row["repo"] != "luci"} ==
           {row["source_path"]: row for row in previous_policy["selected"] if row["repo"] != "luci"} and
           {row["source_path"]: row for row in policy["excluded"] if row["repo"] != "luci"} ==
           {row["source_path"]: row for row in previous_policy["excluded"] if row["repo"] != "luci"},
           "non-LuCI v0.6 rows changed in LuCI policy")

    data_by_blob = blob_contents(checkout, sorted({to_tree[row["source_path"]]["git_blob"]
                                                   for row in selected_luci + excluded_luci
                                                   if row["source_path"] in to_tree}))
    destinations = []
    for row in selected_luci:
        path = row.get("source_path")
        entry = to_tree.get(path)
        _check(entry is not None and entry["kind"] == "blob" and
               row.get("source_commit") == to_commit and
               row.get("git_blob") == entry["git_blob"] and
               row.get("mode") == entry["mode"],
               f"LuCI selected source tree identity differs: {path}")
        data = data_by_blob[entry["git_blob"]]
        _check(hashlib.sha256(data).hexdigest() == row.get("source_sha256") and
               source_route(path, row["proposed_installed_path"], data) ==
               row.get("expected_route"),
               f"LuCI selected source hash/route differs: {path}")
        _check(row.get("installed_bytes_verified") is False,
               f"LuCI selected source claims installed bytes: {path}")
        destinations.append(row["proposed_installed_path"])
    selected_by_path = {row["source_path"]: row for row in selected_luci}
    for addition in added_rows:
        selected_row = selected_by_path.get(addition["source_path"])
        _check(selected_row is not None and
               addition.get("source_commit") == to_commit and
               addition.get("git_blob") == selected_row.get("git_blob") and
               addition.get("mode") == selected_row.get("mode") and
               addition.get("source_sha256") == selected_row.get("source_sha256") and
               addition.get("proposed_installed_path") == selected_row.get("proposed_installed_path") and
               addition.get("expected_route") == selected_row.get("expected_route"),
               f"LuCI selected addition identity differs: {addition.get('source_path')}")
    _check(len(destinations) == len(set(destinations)),
           "LuCI selected destination collision")
    for row in excluded_luci:
        path = row.get("source_path")
        entry = to_tree.get(path)
        _check(entry is not None and entry["kind"] == "blob" and
               row.get("mode") == entry["mode"] and
               row.get("git_blob") == entry["git_blob"] and
               hashlib.sha256(data_by_blob[entry["git_blob"]]).hexdigest() == row.get("sha256"),
               f"LuCI excluded source identity differs: {path}")
    for row in retired_rows:
        path = row.get("source_path")
        old_entry = from_tree.get(path)
        _check(old_entry is not None and old_entry["kind"] == "blob" and
               old_entry["git_blob"] == row.get("baseline_git_blob") and
               old_entry["mode"] == row.get("baseline_mode") and
               path not in to_tree,
               f"LuCI retired path source history differs: {path}")
        old_data = blob_contents(checkout, [old_entry["git_blob"]])[old_entry["git_blob"]]
        _check(hashlib.sha256(old_data).hexdigest() == row.get("baseline_sha256"),
               f"LuCI retired baseline source hash differs: {path}")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 2 and args[0] == "--migration-pin" and args[1] in POLICY_BY_REPOSITORY:
        _path, _raw, policy, _digest = policy_for(args[1])
        print(policy.get("migration", {}).get("from_luci_commit") or "")
        return 0
    if len(args) != 1 or args[0] not in POLICY_BY_REPOSITORY:
        print("usage: python3 -m tools.luci_event_policy {luci|openwrt} | --migration-pin {luci|openwrt}", file=sys.stderr)
        return 2
    path, _raw, policy, digest = policy_for(args[0])
    print(json.dumps({"repository": args[0], "policy_path": path.relative_to(ROOT).as_posix(),
                      "policy_schema": policy["schema"], "policy_sha256": digest,
                      "migration_from_luci_commit": policy.get("migration", {}).get("from_luci_commit"),
                      "pins": policy["pins"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
