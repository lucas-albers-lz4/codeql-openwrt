#!/usr/bin/env python3
"""Run the frozen current-source corpus after a successful same-job R3 handoff.

The manifest is a source-staged oracle. No package-installed byte claim is made.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys

from tools.r3_linux_handoff import (EXPECTED_QUERIES, ROOT, Run, digest,
                                    file_rows, need, pinned, query_id, write_json)
from tools.event_corpus_manifest import (build as build_event_manifest,
                                         event_policy_for)
from tools.event_corpus_manifest import POLICY_SHA256 as EVENT_POLICY_SHA256
from tools.full_tree_candidates import compare as compare_candidates
from tools import direct_commit_corpus_manifest as direct_manifest
from tools import default_branch_corpus_manifest as branch_manifest
from tools import direct_commit_admission as direct_admission
from tools.luci_event_policy import POLICY_BY_REPOSITORY, policy_for

MANIFEST_SHA256 = "9c004ed477665f6567a071eac45051445c61019af927bfa4e51bae4c50ebd490"
PINS = {
    "luci": "b2e0be4b46ec0fd43394c081fa7c50657af14011",
    "openwrt": "bce40f6a15c273778061e8fceced7b9e0f58d99b",
    "packages": "07e0d16305d2b5903b37ad7913e33e18795f81a4",
}
REPOSITORIES = {
    "luci": "https://github.com/openwrt/luci.git",
    "openwrt": "https://github.com/openwrt/openwrt.git",
    "packages": "https://github.com/openwrt/packages.git",
}
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
DIRECT_ALERT_ORACLE = ROOT / "docs/direct-commit-openvpn-alert-v1.json"
DIRECT_ALERT_ORACLE_SHA256 = "14ab2c0d08ef691abf6855a6171d8af1a707671bf5f2311a3088aca56aca07c5"


def relative_path(value: object) -> str:
    need(isinstance(value, str) and value and "\\" not in value, "invalid source/stage path")
    path = PurePosixPath(value)
    need(not path.is_absolute() and path.as_posix() == value and
         all(part not in (".", "..") for part in path.parts), "unsafe source/stage path")
    return value


def validate_manifest(manifest: dict) -> None:
    schema = manifest.get("schema")
    if schema == "mvp-bounded-corpus-v0.6":
        pins = PINS
        selected_count = 128
        repo_counts = Counter({"luci": 65, "openwrt": 51, "packages": 12})
        route_counts = Counter({"plain": 93, "markup": 35})
    elif schema == "mvp-bounded-corpus-v0.8-luci-event":
        policy = json.loads(POLICY_BY_REPOSITORY["luci"]["path"].read_bytes())
        pins = policy["pins"]
        selected_count = 132
        repo_counts = Counter({"luci": 69, "openwrt": 51, "packages": 12})
        route_counts = Counter({"plain": 106, "markup": 26})
    else:
        need(False, "unreviewed corpus schema")
    need(manifest.get("pins") == pins, "unreviewed source pins")
    selected, excluded = manifest.get("selected"), manifest.get("excluded")
    need(isinstance(selected, list) and len(selected) == selected_count and
         isinstance(excluded, list) and len(excluded) == 13, "corpus denominator changed")
    identities, staged = [], []
    routes = Counter()
    repos = Counter()
    for row in selected:
        need(isinstance(row, dict), "invalid selected row")
        repo = row.get("repo")
        need(repo in pins and row.get("source_commit") == pins[repo], "selected source pin mismatch")
        source = relative_path(row.get("source_path"))
        stage = relative_path(row.get("proposed_installed_path"))
        need(isinstance(row.get("source_sha256"), str) and HEX64.fullmatch(row["source_sha256"]) and
             isinstance(row.get("git_blob"), str) and HEX40.fullmatch(row["git_blob"]),
             "missing selected source digest/blob")
        route = row.get("expected_route")
        need(isinstance(route, dict) and route.get("classification") in ("plain", "markup") and
             isinstance(route.get("reason"), str) and route["reason"], "invalid expected route")
        identities.append((repo, source))
        staged.append(stage)
        repos[repo] += 1
        routes[route["classification"]] += 1
    need(len(set(identities)) == selected_count and len(set(staged)) == selected_count,
         "duplicate selected identity/stage")
    need(repos == repo_counts and routes == route_counts, "corpus selection/route count drift")
    excluded_ids = []
    for row in excluded:
        need(isinstance(row, dict) and row.get("repo") in pins, "invalid excluded row")
        source = relative_path(row.get("source_path"))
        need(isinstance(row.get("sha256"), str) and HEX64.fullmatch(row["sha256"]),
             "missing excluded source digest")
        excluded_ids.append((row["repo"], source))
    need(len(set(excluded_ids)) == 13 and not set(identities).intersection(excluded_ids),
         "excluded/selected overlap or duplicate")


def source_bytes(path: Path) -> bytes:
    if path.is_symlink():
        return os.readlink(path).encode()
    need(path.is_file(), f"missing source: {path}")
    return path.read_bytes()


def index_with_retained_routing(run: Run, argv: list, env: dict,
                                route_path: Path, retained_path: Path) -> None:
    try:
        run.call("db-index", argv, env=env)
    finally:
        if route_path.is_file():
            shutil.copyfile(route_path, retained_path)


def validate_event_manifest(manifest_path: Path, receipt_path: Path,
                            inventory_path: Path, source_checkout: Path,
                            *, source_role: str = "incoming_pr_head") -> dict:
    need(source_role in ("incoming_pr_head", "clean_control"), "invalid event source role")
    receipt = json.loads(receipt_path.read_text())
    repository = receipt.get("repository")
    baseline_path, baseline_bytes, baseline, baseline_sha256 = event_policy_for(repository)
    need(digest(baseline_path) == MANIFEST_SHA256 == baseline_sha256,
         "frozen v0.6 event policy digest drift")
    validate_manifest(baseline)
    inventory = json.loads(inventory_path.read_text())
    fresh = compare_candidates(source_checkout, inventory["base_commit"],
                               inventory["head_commit"], baseline, baseline_bytes,
                               receipt["repository"])
    need(fresh == inventory, "event candidate inventory differs from fresh Git objects")
    expected = build_event_manifest(baseline, receipt, inventory, source_checkout,
                                    policy_sha256=baseline_sha256)
    expected["event"].update(identity_receipt_sha256=digest(receipt_path),
                             candidate_inventory_sha256=digest(inventory_path),
                             route_oracle_script_sha256=digest(ROOT / "tools/event_corpus_manifest.py"))
    if source_role == "clean_control":
        expected["event"]["source_role"] = "clean_control"
    manifest = json.loads(manifest_path.read_text())
    need(manifest == expected, "event corpus manifest differs from source-first oracle")
    need(manifest.get("schema") == "mvp-incoming-event-corpus-v1" and
         manifest["event"].get("policy_sha256") == baseline_sha256,
         "invalid event corpus contract")
    return manifest


def validate_direct_commit_manifest(manifest_path: Path, identity_path: Path,
                                    admission_path: Path, inventory_path: Path,
                                    source_checkout: Path, control_checkout: Path) -> tuple[dict, bytes]:
    limit = direct_manifest.MAX_INPUT
    policy_raw = direct_admission.read_regular_bounded(direct_manifest.POLICY, limit)
    identity_raw = direct_admission.read_regular_bounded(identity_path, limit)
    admission_raw = direct_admission.read_regular_bounded(admission_path, limit)
    inventory_raw = direct_admission.read_regular_bounded(inventory_path, limit)
    manifest_raw = direct_admission.read_regular_bounded(manifest_path, limit)
    expected = direct_manifest.build_manifest(policy_raw, identity_raw, admission_raw,
                                              inventory_raw, source_checkout, control_checkout)
    actual = direct_manifest.parse(manifest_raw)
    need(actual == expected, "direct-commit manifest differs from fresh source oracle")
    need(actual.get("schema") == "mvp-direct-commit-corpus-v1" and
         actual.get("status") == "historical_direct_commit_source_first_oracle_only" and
         len(actual["selected"]) == 112 and len(actual["excluded"]) == 11 and
         actual["event"].get("kind") == "direct_commit" and
         actual["event"].get("source_role") == "historical_direct_commit" and
         "pr_number" not in actual["event"] and
         actual["event"].get("historical_policy_sha256") == direct_manifest.POLICY_SHA256,
         "direct-commit corpus contract differs")
    return actual, manifest_raw


def validate_default_branch_manifest(manifest_path: Path, previous_path: Path,
                                     current_path: Path, gap_path: Path,
                                     identity_path: Path, inventory_path: Path,
                                     source_checkout: Path,
                                     control_checkout: Path) -> tuple[dict, bytes]:
    identity_raw, identity = branch_manifest.read_small(identity_path)
    repository = identity.get("repository", "").removeprefix("openwrt/")
    _policy_path, _policy_raw, policy, policy_sha256 = policy_for(repository)
    validate_manifest(policy)
    manifest_raw, actual = branch_manifest.read_small(manifest_path)
    expected = branch_manifest.build(previous_path, current_path, gap_path,
                                     identity_path, inventory_path,
                                     source_checkout, control_checkout)
    need(actual == expected, 'default-branch manifest differs from fresh linked oracle')
    need(actual.get('schema') == 'mvp-default-branch-commit-corpus-v1' and
         actual.get('status') == 'source_first_default_branch_oracle_only' and
         len(actual['selected']) == len(policy['selected']) and
         len(actual['excluded']) == len(policy['excluded']) and
         actual['event'].get('kind') == 'default_branch_commit' and
         actual['event'].get('source_role') == 'incoming_default_branch_first_parent' and
         actual['event'].get('base_commit') == actual['event'].get('first_parent_commit') and
         'pr_number' not in actual['event'] and
         actual['event'].get('policy_sha256') == policy_sha256,
         'default-branch corpus contract differs')
    return actual, manifest_raw


def assert_direct_known_alert(triage: dict, manifest: dict, release: dict) -> dict:
    oracle_raw = direct_admission.read_regular_bounded(DIRECT_ALERT_ORACLE, 100_000)
    need(hashlib.sha256(oracle_raw).hexdigest() == DIRECT_ALERT_ORACLE_SHA256,
         "direct-commit alert oracle digest differs")
    oracle = direct_manifest.parse(oracle_raw)
    need(oracle.get("schema") == "direct-commit-openvpn-alert-oracle-v1" and
         oracle.get("expected_multiplicity") == 1 and
         oracle.get("release_tag") == release["tag"] and
         oracle.get("source_commit") == manifest["event"]["head_commit"] and
         oracle.get("historical_policy_sha256") == manifest["event"]["historical_policy_sha256"],
         "direct-commit alert oracle identity differs")
    expected = oracle.get("expected_result")
    need(isinstance(expected, dict) and set(expected) ==
         {"rule_id", "uri", "start_line", "start_column", "end_line", "end_column", "level"},
         "direct-commit expected result malformed")
    sources = [row for row in manifest["selected"]
               if row["proposed_installed_path"] == expected["uri"]]
    need(len(sources) == 1 and sources[0]["source_sha256"] == oracle["source_sha256"] and
         sources[0]["source_commit"] == oracle["source_commit"],
         "direct-commit alert source differs")
    rows = triage.get("results_for_triage")
    need(triage.get("status") == "triage_required" and isinstance(rows, list) and
         triage.get("result_count") == len(rows) and
         sum(row == expected for row in rows) == 1,
         "historical OpenVPN alert tuple/multiplicity missing")
    return {"schema": "direct-commit-known-alert-assertion-v1", "status": "known_alert_observed",
            "oracle_sha256": DIRECT_ALERT_ORACLE_SHA256,
            "source_commit": oracle["source_commit"], "expected_result": expected,
            "multiplicity": 1, "total_triage_results": len(rows),
            "limits": ["Other results remain triage findings; fixed no-alert control and live Gate 8 are separate."]}


def run_current(lock_path: Path, manifest_path: Path, prior_root: Path, run_id: str,
                *, event_context: tuple[Path, ...] | None = None,
                default_branch_context: tuple[Path, ...] | None = None,
                run_label: str | None = None) -> None:
    lock = json.loads(lock_path.read_text())
    pinned(lock)
    need(not (event_context is not None and default_branch_context is not None),
         'conflicting corpus contexts')
    branch = default_branch_context is not None
    event = event_context is not None or branch
    direct = event_context is not None and len(event_context) == 5
    validated_manifest_raw = None
    need(run_label in (None, "control-corpus"), "invalid corpus run label")
    need(run_label is None or event, "control requires event oracle")
    need(not direct or run_label is None, "direct-commit control requires separate contract")
    need(not branch or run_label is None, 'default-branch control requires separate contract')
    if event:
        if branch:
            need(len(default_branch_context) == 7, 'invalid default-branch context')
            manifest, validated_manifest_raw = validate_default_branch_manifest(
                manifest_path, *default_branch_context)
        elif direct:
            identity_path, admission_path, inventory_path, source_checkout, control_checkout = event_context
            manifest, validated_manifest_raw = validate_direct_commit_manifest(
                manifest_path, identity_path, admission_path, inventory_path,
                source_checkout, control_checkout)
        else:
            need(len(event_context) == 3, "invalid event context")
            receipt_path, inventory_path, source_checkout = event_context
            manifest = validate_event_manifest(manifest_path, receipt_path,
                                               inventory_path, source_checkout,
                                               source_role="clean_control" if run_label == "control-corpus" else "incoming_pr_head")
    else:
        need(digest(manifest_path) == MANIFEST_SHA256, "current corpus manifest digest drift")
        manifest = json.loads(manifest_path.read_text())
        validate_manifest(manifest)
    pins = manifest["pins"]
    selected_count, excluded_count = len(manifest["selected"]), len(manifest["excluded"])
    route_counts = Counter(row["expected_route"]["classification"] for row in manifest["selected"])
    prior = json.loads((prior_root / "receipt.json").read_text())
    need(prior.get("status") == "accepted" and
         prior.get("preflight", {}).get("run_id") == run_id and
         prior["preflight"].get("lock_sha256") == digest(lock_path),
         "fresh R3 handoff receipt absent or mismatched")
    release = lock["release"]
    need(prior["release"].get("tag") == release["tag"] and
         prior["release"].get("producer_commit") == release["commit"] and
         prior["release"].get("asset_sha256") == release["asset_sha256"] and
         prior["release"].get("isImmutable") is True and
         prior["codeql"].get("binary_sha256") == release["codeql_binary_sha256"],
         "prior handoff used a different release or CodeQL binary")
    consumer_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    need(consumer_sha == prior["preflight"].get("consumer_sha") and
         not subprocess.check_output(["git", "status", "--porcelain=v1"], cwd=ROOT, text=True).strip(),
         "consumer revision/dirty state changed after handoff")
    codeql = prior_root / "cli/codeql/codeql"
    original_bundle = prior_root / "bundle/codeql-ucode-linux"
    need(digest(codeql) == release["codeql_binary_sha256"] and
         digest(original_bundle / "bundle-manifest.json") == release["manifest_sha256"],
         "released tool or bundle changed after R3")
    released_route_source_sha256 = None
    if event:
        producer_git = prior_root / "sources/producer.git"
        route_source = subprocess.check_output(
            ["git", "--git-dir", str(producer_git), "show",
             release["commit"] + ":extractor/src/extractor.rs"])
        released_route_source_sha256 = hashlib.sha256(route_source).hexdigest()
        need(released_route_source_sha256 ==
             manifest["event"]["route_oracle_basis"]["extractor_source_sha256"],
             "released producer routing source differs from event oracle basis")
    free_bytes = shutil.disk_usage(prior_root).free
    need(free_bytes >= 5 * 1024**3 and (os.cpu_count() or 0) >= 2,
         "insufficient disk or CPU for current-corpus run")
    memory = Path("/proc/meminfo").read_text()
    available = re.search(r"(?m)^MemAvailable:\s*(\d+) kB$", memory)
    need(available is not None and int(available.group(1)) >= 2 * 1024**2,
         "less than 2 GiB available memory")
    run = Run(prior_root / ("default-branch-corpus" if branch else
                            "direct-commit-corpus" if direct else
                            (run_label or ("event-corpus" if event else "current-corpus"))), run_id)
    try:
        if direct or branch:
            snapshot = run.root / ("validated-default-branch-manifest.json" if branch else
                                   "validated-direct-manifest.json")
            snapshot.write_bytes(validated_manifest_raw)
            need(digest(snapshot) == hashlib.sha256(validated_manifest_raw).hexdigest(),
                 "validated direct manifest snapshot differs")
            manifest_path = snapshot
        bundle = run.root / "bundle/codeql-ucode-linux"
        need(not any(path.is_symlink() for path in original_bundle.rglob("*")),
             "release bundle gained a symlink after R3")
        shutil.copytree(original_bundle, bundle, symlinks=True)
        suite = bundle / "ql/src/codeql-suites/code-scanning.qls"
        need(digest(suite) == release["suite_sha256"] and
             digest(bundle / "extractor-pack/tools/linux64/extractor") == release["extractor_sha256"],
             "copied release suite/extractor differs")
        for key, rel in (("library_lock_sha256", "ql/lib/codeql-pack.lock.yml"),
                         ("query_lock_sha256", "ql/src/codeql-pack.lock.yml")):
            need(digest(bundle / rel) == release[key], "copied release lock differs")
        dependencies = prior_root / "home/.codeql/packages"
        need(dependencies.is_dir(), "R3 locked dependencies missing")
        (run.root / "home/.codeql").mkdir(parents=True)
        shutil.copytree(dependencies, run.root / "home/.codeql/packages")
        run.env["PATH"] = str(codeql.parent) + os.pathsep + run.env.get("PATH", "")
        stage = run.root / "stage"
        repos = {}
        for name, pin in pins.items():
            repo = run.root / "sources" / name
            run.call(f"{name}-init", ["git", "init", repo])
            run.call(f"{name}-remote", ["git", "-C", repo, "remote", "add", "origin", REPOSITORIES[name]])
            run.call(f"{name}-fetch", ["git", "-C", repo, "fetch", "--depth=1", "origin", pin])
            run.call(f"{name}-checkout", ["git", "-C", repo, "checkout", "--detach", pin])
            need(run.call(f"{name}-head", ["git", "-C", repo, "rev-parse", "HEAD"]).strip() == pin and
                 not run.call(f"{name}-status", ["git", "-C", repo, "status", "--porcelain=v1"]).strip(),
                 f"{name} checkout SHA/dirty mismatch")
            repos[name] = repo
        for index, row in enumerate(manifest["excluded"]):
            source = repos[row["repo"]] / row["source_path"]
            need(hashlib.sha256(source_bytes(source)).hexdigest() == row["sha256"],
                 f"excluded source mismatch: {row['source_path']}")
            if row.get("git_blob"):
                got = run.call(f"excluded-blob-{index:03d}", ["git", "-C", repos[row["repo"]], "rev-parse",
                                                   pins[row["repo"]] + ":" + row["source_path"]]).strip()
                need(got == row["git_blob"], "excluded Git blob mismatch")
        for index, row in enumerate(manifest["selected"]):
            repo = repos[row["repo"]]
            source = repo / row["source_path"]
            need(source.is_file() and not source.is_symlink() and digest(source) == row["source_sha256"],
                 f"selected source mismatch: {row['source_path']}")
            got = run.call(f"selected-blob-{index:03d}", ["git", "-C", repo, "rev-parse",
                                                row["source_commit"] + ":" + row["source_path"]]).strip()
            need(got == row["git_blob"], "selected Git blob mismatch")
            target = stage / row["proposed_installed_path"]
            need(not target.exists(), "staged-path collision")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            need(digest(target) == row["source_sha256"], "stage/source byte mismatch")
        write_json(run.root / "preflight.json", {"run_id": run_id, "consumer_sha": consumer_sha,
                   "r3_receipt_sha256": digest(prior_root / "receipt.json"),
                   "manifest_sha256": digest(manifest_path), "release_tag": release["tag"],
                   "release_commit": release["commit"], "source_pins": pins,
                   **({"event": manifest["event"]} if event else {}),
                   **({"released_route_source_sha256": released_route_source_sha256,
                       "released_route_source_matches_oracle": True} if event else {}),
                   "free_disk_bytes": free_bytes, "cpu_count": os.cpu_count(),
                   "available_memory_kib": int(available.group(1)),
                   "selected_count": selected_count, "excluded_count": excluded_count,
                   "actual_package_installed_bytes_verified": False,
                   "wifi_scripts_config_assumed": "CONFIG_WIFI_SCRIPTS_UCODE=y"})
        db = run.root / "db/current"
        common = run.root / "cache/common"
        # Query dependency resolution uses --common-caches, not HOME's package cache.
        shutil.copytree(dependencies, common / "packages")
        compile_cache = run.root / "cache/compilation"
        search = os.pathsep.join(str(bundle / p) for p in ("extractor-pack", "ql/lib", "ql/src"))
        env = dict(run.env, CODEQL_UCODE_STAGED_ROOT=str(stage))
        run.call("db-init", [codeql, "database", "init", db, "--language=ucode",
                             f"--search-path={search}", f"--common-caches={common}",
                             f"--source-root={stage}"], env=env)
        route_path = db / "trap/ucode/routing.json"
        out = run.root / "out"
        index_with_retained_routing(run, [codeql, "database", "index-files", "--language=ucode",
                                        "--include=**/*", f"--working-dir={stage}",
                                        f"--common-caches={common}", "--threads=1", "--ram=2048", db],
                                    env, route_path, out / "routing.json")
        need(route_path.is_file(), "routing report missing after index")
        routing = json.loads(route_path.read_text())
        actual_routes = Counter((d["installed_path"], d["classification"], d["reason"], d["status"])
                                for d in routing["decisions"])
        expected_routes = Counter((row["proposed_installed_path"],
                                   row["expected_route"]["classification"],
                                   row["expected_route"]["reason"],
                                   "plain_route_selected" if row["expected_route"]["classification"] == "plain" else "inconclusive")
                                  for row in manifest["selected"])
        need(actual_routes == expected_routes and routing.get("input_count") == selected_count and
             routing.get("plain_count") == route_counts["plain"] and routing.get("markup_count") == route_counts["markup"] and
             routing.get("markup_inconclusive_count") == route_counts["markup"] and
             all(routing.get(k) == 0 for k in ("excluded_count", "uncertain_count", "duplicate_input_count")),
             "route identities/counts differ from source oracle")
        run.call("db-finalize", [codeql, "database", "finalize", db,
                                 f"--common-caches={common}"], env=env)
        diagnostics = {}
        for label, query in (("successful", "SuccessfullyExtractedFiles.ql"),
                             ("errors", "ExtractionErrors.ql")):
            bqrs = out / (label + ".bqrs")
            run.call(label + "-query", [codeql, "query", "run", bundle / "ql/src/diagnostics" / query,
                                        f"--database={db}", f"--search-path={search}",
                                        f"--common-caches={common}", f"--compilation-cache={compile_cache}",
                                        "--no-default-compilation-cache", "--threads=1", "--ram=2048",
                                        f"--output={bqrs}"])
            decoded = run.call(label + "-decode", [codeql, "bqrs", "decode", "--format=json",
                                                   "--entities=url,string", bqrs])
            (out / (label + ".json")).write_text(decoded)
            diagnostics[label] = json.loads(decoded)["#select"]["tuples"]
        successes = file_rows(diagnostics["successful"], stage)
        expected_files = [row["proposed_installed_path"] for row in manifest["selected"]]
        need(Counter(successes) == Counter(expected_files) and not diagnostics["errors"],
             "successful identity or extraction-error mismatch")
        decisions = {d["installed_path"]: d for d in routing["decisions"]}
        success_counts = Counter(successes)
        coverage_name = "coverage-default-branch.json" if branch else "coverage-direct-commit.json" if direct else "coverage-event.json" if event else "coverage-v0.6.json"
        coverage = {"schema": "ucode-default-branch-corpus-coverage-v1" if branch else
                    "ucode-direct-commit-corpus-coverage-v1" if direct else
                    "ucode-event-corpus-coverage-v1" if event else
                    "ucode-current-corpus-coverage-v0.6",
                    "source_manifest_sha256": digest(manifest_path),
                    **({"event": manifest["event"]} if event else {}),
                    "release_tag": release["tag"], "producer_commit": release["commit"],
                    "source_pins": pins, "actual_package_installed_bytes_verified": False,
                    "counts": {"selected": selected_count, "extracted_once": selected_count, "errored": 0,
                               "modeled_markup_inconclusive": route_counts["markup"], "excluded": excluded_count},
                    "selected": [{"repo": row["repo"], "source_commit": row["source_commit"],
                                  "source_path": row["source_path"],
                                  "source_sha256": row["source_sha256"],
                                  "git_blob": row["git_blob"],
                                  "staged_path": row["proposed_installed_path"],
                                  "route_classification": decisions[row["proposed_installed_path"]]["classification"],
                                  "route_reason": decisions[row["proposed_installed_path"]]["reason"],
                                  "route_status": decisions[row["proposed_installed_path"]]["status"],
                                  "extracted_count": success_counts[row["proposed_installed_path"]],
                                  "extraction_error_count": 0}
                                 for row in manifest["selected"]],
                    "excluded": manifest["excluded"]}
        write_json(out / coverage_name, coverage)
        resolved = json.loads(run.call("resolve-suite", [codeql, "resolve", "queries", "--format=json", suite,
                                                       f"--search-path={search}", f"--common-caches={common}"]))
        rules = []
        for path_text in resolved:
            path = Path(path_text).resolve()
            need(path.is_relative_to((bundle / "ql/src").resolve()), "suite query outside release bundle")
            rel = path.relative_to(bundle / "ql/src").as_posix()
            need(rel in EXPECTED_QUERIES and query_id(path) == EXPECTED_QUERIES[rel],
                 "suite query path/ID mismatch")
            rules.append(EXPECTED_QUERIES[rel])
        need(Counter(rules) == Counter(release["expected_rules"]), "resolved suite changed")
        sarif = out / "default-suite.sarif"
        run.call("analyze", [codeql, "database", "analyze", db, suite, "--format=sarifv2.1.0",
                             f"--output={sarif}", f"--search-path={search}",
                             f"--common-caches={common}", f"--compilation-cache={compile_cache}",
                             "--no-default-compilation-cache", "--threads=1", "--ram=2048"])
        producer = {"sha": release["commit"], "pack_sha256": release["asset_sha256"],
                    "codeql_version": lock["codeql"]["version"], "suite_sha256": release["suite_sha256"]}
        acceptance = {"schema": "ucode-sarif-event-triage-v1" if event else
                      "ucode-sarif-acceptance-v1", "producer": producer,
                      "sources": [{"uri": row["proposed_installed_path"], "sha256": row["source_sha256"]}
                                  for row in manifest["selected"]],
                      "expected_extracted": expected_files, "expected_rules": release["expected_rules"],
                      "expected_sarif_descriptors": ["ucode/m4/direct-rpc-shell-word"]}
        if not event:
            acceptance["expected_results"] = []
        acceptance_name = "event-triage-input.json" if event else "source-first-acceptance.json"
        write_json(out / acceptance_name, acceptance)
        receipt = {"schema": "ucode-sarif-run-v1", "run_id": run_id, "producer": producer,
                   "sarif_sha256": digest(sarif), "successful_files": successes,
                   "extraction_errors": diagnostics["errors"], "resolved_rules": rules,
                   "commands": list(run.commands), "route_sha256": digest(out / "routing.json"),
                   "consumer_sha": consumer_sha, "release_tag": release["tag"],
                   "codeql_binary_sha256": digest(codeql)}
        write_json(out / "producer-receipt.json", receipt)
        consumer_args = [sys.executable, "-B", ROOT / "tools/sarif_accept.py",
                         "--sarif", sarif, "--manifest", out / acceptance_name,
                         "--receipt", out / "producer-receipt.json", "--source-root", stage]
        if event:
            consumer_args.append("--event-triage")
        accepted_text = run.call("triage" if event else "accept", consumer_args)
        accepted_name = "triage.json" if event else "accepted.json"
        (out / accepted_name).write_text(accepted_text)
        if direct:
            direct_assertion = assert_direct_known_alert(json.loads(accepted_text), manifest, release)
            direct_assertion["triage_sha256"] = digest(out / accepted_name)
            write_json(out / "known-alert-assertion.json", direct_assertion)
        for name, pin in pins.items():
            repo = repos[name]
            need(subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"],
                                         text=True).strip() == pin and
                 not subprocess.check_output(["git", "-C", str(repo), "status", "--porcelain=v1"],
                                             text=True).strip(),
                 f"{name} source checkout changed during run")
        for row in manifest["selected"]:
            need(digest(repos[row["repo"]] / row["source_path"]) == row["source_sha256"] and
                 digest(stage / row["proposed_installed_path"]) == row["source_sha256"],
                 f"selected source/stage changed during run: {row['source_path']}")
        for row in manifest["excluded"]:
            need(hashlib.sha256(source_bytes(repos[row["repo"]] / row["source_path"])).hexdigest()
                 == row["sha256"], f"excluded source changed during run: {row['source_path']}")
        triage = json.loads(accepted_text) if event else None
        write_json(run.root / "receipt.json", {"schema": "ucode-default-branch-corpus-linux-v1" if branch else
                   "ucode-direct-commit-corpus-linux-v1" if direct else
                   "ucode-event-corpus-linux-v1" if event else
                   "ucode-current-corpus-linux-v1",
                   "status": triage["status"] if event else "accepted",
                   "run_id": run_id, "release_tag": release["tag"],
                   "producer_commit": release["commit"], "consumer_sha": consumer_sha,
                   "manifest_sha256": digest(manifest_path), "source_pins": pins,
                   **({"event": manifest["event"]} if event else {}),
                   **({"released_route_source_sha256": released_route_source_sha256,
                       "released_route_source_matches_oracle": True} if event else {}),
                   "selected_count": len(expected_files), "route_counts": {k: routing.get(k) for k in
                    ("input_count", "plain_count", "markup_count", "markup_inconclusive_count",
                     "uncertain_count", "excluded_count", "duplicate_input_count")},
                   "successful_count": len(successes), "extraction_error_count": 0,
                   "coverage_sha256": digest(out / coverage_name),
                   "resolved_rules": rules, "sarif_sha256": digest(sarif),
                   "accepted_sha256": digest(out / accepted_name),
                   **({"known_alert_assertion_sha256": digest(out / "known-alert-assertion.json")}
                      if direct else {}),
                   "commands_sha256": digest(run.root / "commands.json"),
                   "actual_package_installed_bytes_verified": False})
    except Exception as exc:
        write_json(run.root / "failure.json", {"status": "failed, not a pass", "error": repr(exc),
                                              "commands_sha256": digest(run.root / "commands.json") if
                                              (run.root / "commands.json").exists() else None})
        raise


if __name__ == "__main__":
    need(len(sys.argv) == 5,
         "usage: current_corpus_linux.py RELEASE_LOCK CORPUS_MANIFEST R3_RUN_ROOT RUN_ID")
    run_current(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
