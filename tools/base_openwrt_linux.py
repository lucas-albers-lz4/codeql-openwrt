"""Run the pinned base OpenWrt source profile through the released stage runner."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from tools.r25_package_handoff import clean_environment, verify_bundle_inputs
from tools.r3_linux_handoff import (
    ROOT, Run, bootstrap_verified_release, digest, file_rows, need, pinned, write_json,
)
from tools.sarif_accept import EVENT_SCHEMA, RUN_SCHEMA, triage

SOURCE_COMMIT = "1887aaf81978cca4972659635b80b5ce4c227eb5"
SOURCE_TREE = "06d148f650b642b4620218906d6a87099139100c"
SOURCE_URL = "https://github.com/openwrt/openwrt.git"
MANIFEST_DIGEST = "2af75fe89d0584aa06128634d4022391f0c31b4160e040e2b6c45403b99ad8f2"
UBUS_QUERY = "ql/src/m4/CliUbusSyntax.ql"
UBUS_ORACLE = ROOT / "docs/openwrt-base-25-12-ubus-oracle.json"
LUCI_INCLUDE_QUERY = "ql/src/m4/LuciMarkupIncludeTargets.ql"
LUCI_INCLUDE_ORACLE = ROOT / "docs/openwrt-luci-dec07-include-oracle.json"
LUCI_TEMPLATE_ROOT = "usr/share/ucode/luci/template/"


@dataclass(frozen=True)
class SourceProfile:
    repository: str
    url: str
    commit: str
    tree: str
    digest: str
    schema: str
    selected: int
    excluded: int
    components: tuple[str, ...] = ()


PROFILE_MANIFESTS = {
    "platform-25-12": "docs/openwrt-platform-25-12-source-manifest.json",
    "network-25-12": "docs/openwrt-network-25-12-source-manifest.json",
    "wifi-25-12": "docs/openwrt-wifi-25-12-source-manifest.json",
    "base-extras-25-12": "docs/openwrt-base-25-12-extras-source-manifest.json",
}


PROFILES = {
    "base": SourceProfile("openwrt", SOURCE_URL, SOURCE_COMMIT, SOURCE_TREE,
                          MANIFEST_DIGEST, "openwrt-base-only-source-manifest-v1", 51, 1),
    "mwan3-uvol": SourceProfile("packages", "https://github.com/openwrt/packages.git",
                               "07e0d16305d2b5903b37ad7913e33e18795f81a4",
                               "a6b0fc0935cbfeedb810e6e991b6940f71548ea7",
                               "de14a9d5bcd20f60aa252772e60516545ccd0aa69805a4ebbbf8995ba30d9c24",
                               "openwrt-packages-source-manifest-v1", 6, 0),
    "adblock-snort": SourceProfile("packages", "https://github.com/openwrt/packages.git",
                                  "07e0d16305d2b5903b37ad7913e33e18795f81a4",
                                  "a6b0fc0935cbfeedb810e6e991b6940f71548ea7",
                                  "a6e4018be5168c77785a8ddcc0ba8f1280a5491d07a368a258a8abb530bf4cb9",
                                  "openwrt-packages-source-manifest-v1", 5, 3),
    "librespeed-uneighbord": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "07e0d16305d2b5903b37ad7913e33e18795f81a4",
        "a6b0fc0935cbfeedb810e6e991b6940f71548ea7",
        "bf652e49ad24939f06d2a4c611dee87909fce7ee4511b8fe3e866a028f4f4e98",
        "openwrt-packages-source-manifest-v1", 3, 0),
    "luci-ranked-first": SourceProfile(
        "luci", "https://github.com/openwrt/luci.git",
        "b2e0be4b46ec0fd43394c081fa7c50657af14011",
        "34b39b1f15d8a68898d84cab7f48e87f1ba80ac6",
        "4247ddef69094dfb0fe8e32970f1ee2c934a9eb5b1f97e3e1c70b968685e4e4e",
        "openwrt-packages-source-manifest-v1", 49, 2),
    "prometheus-ucode": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "07e0d16305d2b5903b37ad7913e33e18795f81a4",
        "a6b0fc0935cbfeedb810e6e991b6940f71548ea7",
        "8672f442aab8b9274cd1e19b70c587b551e22834e50212b47660d40e9b683f47",
        "openwrt-packages-source-manifest-v1", 12, 8),
    "luci-ranked-remaining": SourceProfile(
        "luci", "https://github.com/openwrt/luci.git",
        "b2e0be4b46ec0fd43394c081fa7c50657af14011",
        "34b39b1f15d8a68898d84cab7f48e87f1ba80ac6",
        "be5d3cec35c2455c30000a21894d501e03a930f1c9c13c0eef17f663d8eeb43c",
        "openwrt-packages-source-manifest-v1", 16, 2),
    "luci-refreshed": SourceProfile(
        "luci", "https://github.com/openwrt/luci.git",
        "2969beb51d64bef71ac17351c8393c099f37082c",
        "4204583638f7dfbdf4b9bf4cc49662f27c33aaa1",
        "3735d699ed6056bcc2ee631e5127ec3ad6b2247ac6f4b8df610a611ab22d7068",
        "openwrt-packages-source-manifest-v1", 69, 4),
    "packages-wave-batch-one": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "3bb823c6154eb44c1ab5bd7c772d1ab3b7ea1a32",
        "d9c0c5c93350b430bad2d6444fe44285bf70e62e",
        "40b34fff29ee63a260ab941b2c310d9af186b1f914c52fb2e7f4a9cb8d39aaa7",
        "openwrt-packages-source-manifest-v1", 48, 3),
    "base-dec06": SourceProfile(
        "openwrt", "https://github.com/openwrt/openwrt.git",
        "60ec95f791f326cd8b0d011ed4e7b324e9f3a07b", "5b6e3f5854f02582ae0664329d2458ae39aa6e16",
        "81bccbff3cf2890fc4dc1a1643a387b2110ce0119c02e421270b8dfa895fdd29",
        "openwrt-base-only-source-manifest-v1", 51, 1),
    "luci-dec06": SourceProfile(
        "luci", "https://github.com/openwrt/luci.git",
        "59a64516b2d899e4c199c7fb915f1d9f9f1983db", "50eefd8ce4760914baf69d316cc030990b963c92",
        "a62970de66125f4696f6be4c988ce6e03b66e24ed1d68b41b64c69c39d578294",
        "openwrt-packages-source-manifest-v1", 70, 4),
    "luci-dec07": SourceProfile(
        "luci", "https://github.com/openwrt/luci.git",
        "20ec61d6bb3d980e03b498a9546a682ee8e8e280",
        "34a21921435c66d4297d3d2dfeddd6cb18f05105",
        "0d77f7cbbb98b06b42acc1360c52768e5dc10d2a4133d22bef223f5acf22d62f",
        "openwrt-packages-source-manifest-v1", 77, 8),
    "platform-25-12": SourceProfile(
        "openwrt", "https://github.com/openwrt/openwrt.git",
        "3ba977cd0d0f2e1e0ae835c467bbc6f7f8f7b9c5",
        "3a310d4ffeaafad808c3cadbd27583454e1feaf4",
        "b3a290ca0d3f7d23ad7865d4ad8ebae22d31aad3ec5a4c64b264f52873bbadb7",
        "openwrt-packages-source-manifest-v1", 19, 1),
    "network-25-12": SourceProfile(
        "openwrt", "https://github.com/openwrt/openwrt.git",
        "3ba977cd0d0f2e1e0ae835c467bbc6f7f8f7b9c5",
        "3a310d4ffeaafad808c3cadbd27583454e1feaf4",
        "302597fcea1090f6999f7847213ef8d87e8c11e2ec8768a8feed2a28e92583da",
        "openwrt-packages-source-manifest-v1", 5, 2),
    "exporter-25-12": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "40d6f1daaf7f79ddf48f049cdcfc20c4b3e501a5",
        "39466c726f8a63e7d26cd18188f98c8e619fd5e5",
        "d006b8cd1bcc978bf58a52800b33a4d9c0b2b6f1a50be2db80fc58679592535b",
        "openwrt-packages-source-manifest-v1", 14, 7),
    "wifi-25-12": SourceProfile(
        "openwrt", "https://github.com/openwrt/openwrt.git",
        "3ba977cd0d0f2e1e0ae835c467bbc6f7f8f7b9c5",
        "3a310d4ffeaafad808c3cadbd27583454e1feaf4",
        "f39795c2a97f807efc42a1222e4721ff90fcec6eca043e26fb61f33ee842d533",
        "openwrt-packages-source-manifest-v1", 17, 1),
    "base-extras-25-12": SourceProfile(
        "openwrt", "https://github.com/openwrt/openwrt.git",
        "3ba977cd0d0f2e1e0ae835c467bbc6f7f8f7b9c5",
        "3a310d4ffeaafad808c3cadbd27583454e1feaf4",
        "5deb8e3b007b8f8da2a782b6e410101f379a5e2c394fa836396761d76e36dba3",
        "openwrt-packages-source-manifest-v1", 4, 0),
    "base-25-12": SourceProfile(
        "openwrt", "https://github.com/openwrt/openwrt.git",
        "3ba977cd0d0f2e1e0ae835c467bbc6f7f8f7b9c5",
        "3a310d4ffeaafad808c3cadbd27583454e1feaf4",
        "08733455a360a5db1c38dc016670f95efd918ce07ad03d09d25f2f89a89fe8a0",
        "openwrt-source-profile-composition-v1", 45, 4,
        ("platform-25-12", "network-25-12", "wifi-25-12", "base-extras-25-12")),
    "luci-themes-25-12": SourceProfile(
        "luci", "https://github.com/openwrt/luci.git",
        "397a3fe3ec07ed6a9c7860fbd3acaffd7682ef33",
        "b18194acdf7c4a99ae341f9e13b1128f77021165",
        "51cc5f57357847d4189e81b609298aebf62c4f51e672f9089ecb5000c7b47dcb",
        "openwrt-packages-source-manifest-v1", 4, 0),
    "uvol-25-12": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "40d6f1daaf7f79ddf48f049cdcfc20c4b3e501a5",
        "39466c726f8a63e7d26cd18188f98c8e619fd5e5",
        "f803594f7b04f46a5b48e50c8125818f2b40dc8dc11ce627e00b9155509c9722",
        "openwrt-packages-source-manifest-v1", 5, 3),
    "packages-wave-batch-two": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "3bb823c6154eb44c1ab5bd7c772d1ab3b7ea1a32",
        "d9c0c5c93350b430bad2d6444fe44285bf70e62e",
        "28fbf3c848e4b5fc7ff3fed0644acd2d430a9a52f0bc24783c3db96c877d0a4e",
        "openwrt-packages-source-manifest-v1", 32, 3),
    "prometheus-dec06": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "3bb823c6154eb44c1ab5bd7c772d1ab3b7ea1a32",
        "d9c0c5c93350b430bad2d6444fe44285bf70e62e",
        "ea8129139691a99b529b0ab5f53ddd5bdfec03ab63d89444139d5b46672847b9",
        "openwrt-packages-source-manifest-v1", 13, 14),
    "prometheus-collectors": SourceProfile(
        "packages", "https://github.com/openwrt/packages.git",
        "07e0d16305d2b5903b37ad7913e33e18795f81a4",
        "a6b0fc0935cbfeedb810e6e991b6940f71548ea7",
        "cf8177fd26ad1afddfa14916fd0a87c67168f9c2469359168759530308082acd",
        "openwrt-packages-source-manifest-v1", 8, 0),
}


def safe_path(value):
    parts = PurePosixPath(value)
    need(not parts.is_absolute() and value == parts.as_posix() and
         len(parts.parts) > 0 and ".." not in parts.parts and
         re.fullmatch(r"[a-zA-Z0-9_./+-]+", value) is not None,
         f"invalid source or stage path: {value!r}")
    return parts


def read_profile(path, spec=PROFILES["base"]):
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == spec.digest, "source manifest digest drift")
    profile = json.loads(raw)
    if spec.components:
        need(profile["schema"] == spec.schema and
             profile["source"] == {"commit": spec.commit, "tree": spec.tree},
             "wrong composed source profile")
        expected_components = [
            {"profile": name, "manifest": PROFILE_MANIFESTS[name],
             "sha256": PROFILES[name].digest}
            for name in spec.components
        ]
        need(profile["components"] == expected_components,
             "composed source profile components differ")
        merged = {
            "schema": "openwrt-packages-source-manifest-v1",
            "source": profile["source"],
            "configuration_assumptions": [],
            "selected": [],
            "excluded": [],
        }
        for name in spec.components:
            component_spec = PROFILES[name]
            component = read_profile(ROOT / PROFILE_MANIFESTS[name], component_spec)
            need(component["source"].get("tree") == spec.tree,
                 f"composed component source tree differs: {name}")
            for assumption in component["configuration_assumptions"]:
                if assumption not in merged["configuration_assumptions"]:
                    merged["configuration_assumptions"].append(assumption)
            merged["selected"].extend(component["selected"])
            merged["excluded"].extend(component["excluded"])
        need(profile["configuration_assumptions"] == merged["configuration_assumptions"],
             "composed source assumptions differ")
        need(profile["selection"] == {
                 "selected_count": spec.selected,
                 "excluded_count": spec.excluded,
                 "selection_basis": "union of the listed component manifest rows",
             }, "composed source selection differs")
        selected_sources = [row["source_path"] for row in merged["selected"]]
        excluded_sources = [row["source_path"] for row in merged["excluded"]]
        destinations = [row["proposed_installed_path"] for row in merged["selected"]]
        need(len(merged["selected"]) == spec.selected and
             len(merged["excluded"]) == spec.excluded and
             len(selected_sources + excluded_sources) == len(set(selected_sources + excluded_sources)) and
             len(destinations) == len(set(destinations)),
             "composed source rows overlap or differ in count")
        return merged
    need(profile["schema"] == spec.schema and
         profile["source"]["commit"] == spec.commit, "wrong base source profile")
    need(len(profile["selected"]) == spec.selected and len(profile["excluded"]) == spec.excluded,
         "base inventory size differs")
    return profile


def stage_profile(profile, repo, stage, env, spec=PROFILES["base"]):
    def git(*args):
        return subprocess.check_output(["git", "--git-dir", str(repo), *args], env=env)
    need(git("rev-parse", f"{spec.commit}^{{tree}}").decode().strip() == spec.tree,
         "base source tree differs")
    sources, destinations, files = set(), set(), []
    for selected, rows in ((True, profile["selected"]), (False, profile["excluded"])):
        for row in rows:
            source = safe_path(row["source_path"])
            need(row["repo"] == spec.repository and row["source_commit"] == spec.commit
                 and source not in sources, f"unexpected source identity: {source}")
            sources.add(source)
            entry = git("ls-tree", "-z", spec.commit, "--", str(source))
            fields, name = entry.rstrip(b"\0").split(b"\t", 1)
            mode, kind, blob = fields.decode().split()
            allowed_mode = mode in ("100644", "100755") or (
                not selected and mode == row.get("git_mode") == "120000")
            need(name.decode() == str(source) and allowed_mode and
                 mode == row.get("git_mode", mode) and
                 kind == "blob" and blob == row["git_blob"], f"source Git identity differs: {source}")
            data = git("cat-file", "blob", blob)
            expected = row["source_sha256"]
            need(hashlib.sha256(data).hexdigest() == expected, f"source hash differs: {source}")
            if not selected:
                continue
            dest = safe_path(row["proposed_installed_path"])
            need(dest not in destinations, f"duplicate staged path: {dest}")
            destinations.add(dest)
            route = row["expected_route"]
            markup = route["classification"] == "markup" and route["reason"] in (
                "markup_tag_content", "ut_markup_extension")
            plain = route["classification"] == "plain" and route["reason"] in (
                "ucode_extension", "ucode_shebang", "rpcd_raw_mode_full_path")
            need(plain or markup, f"unexpected route: {source}")
            out = stage / dest
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("xb") as handle:
                handle.write(data)
            files.append({"path": str(dest), "sha256": expected, "expect_success": True,
                          "route": {**route, "status": "inconclusive" if markup else "plain_route_selected",
                                    "inconclusive_reason": "markup_not_modeled" if markup else None}})
    return files


def inventory_query_digest(bundle, query_path, label):
    manifest = json.loads((bundle / "bundle-manifest.json").read_bytes())
    entries = [row for row in manifest["files"] if row["path"] == query_path]
    query = bundle / query_path
    need(len(entries) == 1 and query.is_file() and not query.is_symlink(),
         f"this release does not include the {label} query")
    query_digest = digest(query)
    need(query_digest == entries[0]["sha256"], f"{label} query differs from bundle manifest")
    return query_digest


def ubus_query_digest(bundle):
    return inventory_query_digest(bundle, UBUS_QUERY, "ubus syntax inventory")


def checked_ubus_sites(decoded, stage, files, oracle):
    selected = {row["path"] for row in files}
    identities, sites = set(), []
    for row in decoded["#select"]["tuples"]:
        entity, path, line, column, receiver = row
        identity = entity["id"]
        need(type(identity) is int and identity not in identities,
             "ubus inventory repeats or lacks a call entity identity")
        identities.add(identity)
        need(path in selected and file_rows([row], stage) == [path]
             and type(line) is int and type(column) is int
             and (entity["url"]["startLine"], entity["url"]["startColumn"]) == (line, column),
             "ubus inventory entity does not match its staged source location")
        sites.append((path, line, column, receiver))
    expected = Counter(map(tuple, oracle))
    observed = Counter(sites)
    need(observed == expected,
         f"ubus inventory differs from source oracle: missing={dict(expected - observed)}, "
         f"unexpected={dict(observed - expected)}")
    return sorted(sites)


def run_inventory_query(run, producer_root, codeql, query_path, query_digest, name):
    bundle = producer_root / "bundle"
    query = bundle / query_path
    need(digest(query) == query_digest, f"{name} query changed in the producer run")
    search_path = ":".join(str(bundle / p) for p in ("extractor-pack", "ql/lib", "ql/src"))
    env = {**run.env, "HOME": str(producer_root / "home")}
    bqrs = run.root / "out" / f"{name}.bqrs"
    run.call(f"{name}-query", [
        codeql, "query", "run", query, f"--database={producer_root / 'database'}",
        f"--search-path={search_path}", f"--common-caches={producer_root / 'cache/queries'}",
        f"--compilation-cache={producer_root / 'cache/compile'}", "--no-default-compilation-cache",
        "--threads=1", "--ram=2048", f"--output={bqrs}",
    ], env=env, cwd=bundle)
    decoded = run.call(f"{name}-decode", [
        codeql, "bqrs", "decode", "--format=json", "--entities=id,url", bqrs,
    ], env=env, cwd=bundle)
    return json.loads(decoded)


def write_ubus_inventory(run, producer_root, codeql, query_digest, lock, spec, files):
    oracle_bytes = UBUS_ORACLE.read_bytes()
    oracle = json.loads(oracle_bytes)
    need(oracle["source_manifest_sha256"] == spec.digest and oracle["source_commit"] == spec.commit,
         "ubus inventory oracle does not match the source profile")
    decoded = run_inventory_query(run, producer_root, codeql, UBUS_QUERY, query_digest, "ubus-inventory")
    sites = checked_ubus_sites(decoded, run.root / "stage", files, oracle["rows"])
    release = lock["release"]
    write_json(run.root / "out/ubus-inventory.json", {
        "schema": "ucode-ubus-syntax-inventory-v1",
        "source_commit": spec.commit,
        "source_manifest_sha256": spec.digest,
        "source_oracle_sha256": hashlib.sha256(oracle_bytes).hexdigest(),
        "producer_tag": release["tag"],
        "producer_commit": release["commit"],
        "producer_manifest_sha256": release["manifest_sha256"],
        "codeql_version": lock["codeql"]["version"],
        "codeql_archive_sha256": lock["codeql"]["sha256"],
        "query_path": UBUS_QUERY,
        "query_sha256": query_digest,
        "sites": [{"path": path, "line": line, "column": column, "receiver": receiver}
                  for path, line, column, receiver in sites],
    })


def checked_luci_include_sites(decoded, stage, files, oracle):
    markup = {row["path"] for row in files if row["route"]["classification"] == "markup"
              and row["path"].startswith(LUCI_TEMPLATE_ROOT)}
    identities, sites = set(), []
    for row in decoded["#select"]["tuples"]:
        need(isinstance(row, list) and len(row) == 6, "invalid LuCI include inventory row")
        entity, path, line, column, disposition, target = row
        need(isinstance(entity, dict), "invalid LuCI include entity")
        identity, location = entity.get("id"), entity.get("url")
        need(type(identity) is int and identity not in identities,
             "LuCI include inventory repeats or lacks a call entity identity")
        identities.add(identity)
        need(isinstance(path, str) and path in markup
             and type(line) is int and line > 0 and type(column) is int and column > 0
             and isinstance(location, dict) and location.get("uri") == (stage / path).as_uri()
             and type(location.get("startLine")) is int and type(location.get("startColumn")) is int
             and (location["startLine"], location["startColumn"]) == (line, column),
             "LuCI include entity does not match its staged source location")
        need(isinstance(target, str) and (
            (disposition == "resolved" and target in markup)
            or (disposition in ("literal_unresolved", "nonliteral") and target == "")
        ), "invalid LuCI include disposition or staged target")
        sites.append((path, line, column, disposition, target))
    expected = Counter(map(tuple, oracle))
    observed = Counter(sites)
    need(observed == expected,
         f"LuCI include inventory differs from source oracle: missing={dict(expected - observed)}, "
         f"unexpected={dict(observed - expected)}")
    return sorted(sites)


def write_luci_include_inventory(run, producer_root, codeql, query_digest, lock, spec, files):
    oracle_bytes = LUCI_INCLUDE_ORACLE.read_bytes()
    oracle = json.loads(oracle_bytes)
    need(oracle["source_manifest_sha256"] == spec.digest
         and oracle["source"] == {"commit": spec.commit, "tree": spec.tree},
         "LuCI include inventory oracle does not match the source profile")
    name = "luci-include-inventory"
    decoded = run_inventory_query(run, producer_root, codeql, LUCI_INCLUDE_QUERY, query_digest, name)
    sites = checked_luci_include_sites(decoded, run.root / "stage", files, oracle["rows"])
    release = lock["release"]
    with (run.root / "out" / f"{name}.json").open("x", encoding="utf-8") as handle:
        json.dump({
            "schema": "ucode-luci-include-inventory-v1",
            "source_commit": spec.commit,
            "source_tree": spec.tree,
            "source_manifest_sha256": spec.digest,
            "source_oracle_sha256": hashlib.sha256(oracle_bytes).hexdigest(),
            "producer_tag": release["tag"],
            "producer_commit": release["commit"],
            "producer_manifest_sha256": release["manifest_sha256"],
            "producer_asset_sha256": release["asset_sha256"],
            "codeql_version": lock["codeql"]["version"],
            "query_path": LUCI_INCLUDE_QUERY,
            "query_sha256": query_digest,
            "sites": [{"path": path, "line": line, "column": column, "disposition": disposition,
                       "target": target} for path, line, column, disposition, target in sites],
        }, handle, indent=2, sort_keys=True)
        handle.write("\n")


def run_base(lock_path, manifest_path, run_root, run_id, spec=PROFILES["base"], *,
             ubus_inventory=False, luci_include_inventory=False):
    need(not ubus_inventory or spec == PROFILES["base-25-12"],
         "ubus inventory is available only on the base-25-12 profile")
    need(not luci_include_inventory or spec == PROFILES["luci-dec07"],
         "LuCI include inventory is available only on the luci-dec07 profile")
    profile = read_profile(manifest_path, spec)
    lock = json.loads(lock_path.read_bytes())
    pinned(lock)
    package_lock = json.loads((ROOT / "docs/r25-package-lock.json").read_bytes())
    source_env = clean_environment()
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, env=source_env, text=True).strip()
    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, env=source_env)
    need(not dirty, "consumer checkout must be clean")
    need(run_root.parent.resolve(strict=True) == run_root.parent and
         not run_root.is_symlink() and shutil.disk_usage(run_root.parent).free >= 15 * 1024**3,
         "base run needs a fresh run directory and 15 GiB free")
    run = Run(run_root, run_id)
    for key in ("GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
        run.env.pop(key, None)
    release_env = {**run.env, "GH_TOKEN": os.environ["GH_TOKEN"], "GH_PROMPT_DISABLED": "1"}
    write_json(run.root / "preflight.json", {
        "schema": "ucode-base-openwrt-preflight-v1", "run_id": run_id, "consumer_sha": sha,
        "consumer_dirty": False, "source_commit": spec.commit, "source_tree": spec.tree,
        "source_manifest_sha256": spec.digest, "release_lock_sha256": digest(lock_path),
    })
    repo = run.root / "sources/openwrt.git"
    run.call("openwrt-init", ["git", "init", "--bare", repo])
    run.call("openwrt-fetch", ["git", "--git-dir", repo, "fetch", "--depth=1",
                              spec.url, spec.commit])
    files = stage_profile(profile, repo, run.root / "stage", run.env, spec)
    oracle = run.root / "stage-oracle.json"
    write_json(oracle, {"schema": "ucode-installed-stage-v1", "files": files})
    bootstrap = bootstrap_verified_release(run, lock, release_env=release_env)
    bundle, codeql, cli_archive = verify_bundle_inputs(run.root, lock, package_lock)
    inventory_digest = ubus_query_digest(bundle) if ubus_inventory else None
    include_digest = (
        inventory_query_digest(bundle, LUCI_INCLUDE_QUERY, "LuCI include inventory")
        if luci_include_inventory else None
    )
    producer_root = run.root / "producer-run"
    run.call("base-producer", [sys.executable, "-B", bundle / "runner/run-installed-stage.py",
        "--bundle", bundle, "--bundle-sha256", lock["release"]["manifest_sha256"],
        "--codeql", codeql, "--codeql-archive", cli_archive, "--stage", run.root / "stage",
        "--oracle", oracle, "--output", producer_root])
    finish(run, profile, files, producer_root, bootstrap, lock, spec)
    if inventory_digest is not None:
        write_ubus_inventory(run, producer_root, codeql, inventory_digest, lock, spec, files)
    if include_digest is not None:
        write_luci_include_inventory(run, producer_root, codeql, include_digest, lock, spec, files)


def finish(run, profile, files, producer_root, bootstrap, lock, spec):
    out = run.root / "out"
    receipt = json.loads((producer_root / "receipt.json").read_bytes())
    sarif = producer_root / "output/default-suite.sarif"
    expected = {row["path"]: 1 for row in files}
    need(receipt["successful_files"] == expected and receipt["extraction_errors"] == [],
         "producer extraction differs from the base oracle")
    need(receipt["stage_files"] == {row["path"]: row["sha256"] for row in files},
         "producer stage bytes differ from the base oracle")
    routing_path = producer_root / "output/routing.json"
    need(digest(routing_path) == receipt["routing_sha256"], "producer routing digest differs")
    decisions = json.loads(routing_path.read_bytes())["decisions"]
    expected_routes = {row["path"]: row["route"] for row in files}
    routes = {row["installed_path"]: {key: row.get(key) for key in
              ("classification", "reason", "status", "inconclusive_reason")} for row in decisions}
    need(len(decisions) == len(expected_routes) and routes == expected_routes,
         "producer observed routes differ from the source oracle")
    acceptance = out / "event-triage-input.json"
    write_json(acceptance, {
        "schema": EVENT_SCHEMA, "producer": bootstrap["producer"],
        "expected_extracted": sorted(expected),
        "sources": [{"uri": x["path"], "sha256": x["sha256"]} for x in files],
        "expected_rules": lock["release"]["expected_rules"],
        "expected_sarif_descriptors": ["ucode/m4/direct-rpc-shell-word"],
    })
    triage_receipt = out / "producer-triage-receipt.json"
    write_json(triage_receipt, {
        "schema": RUN_SCHEMA, "producer": bootstrap["producer"], "run_id": run.run_id,
        "successful_files": sorted(receipt["successful_files"]),
        "extraction_errors": receipt["extraction_errors"], "sarif_sha256": receipt["sarif"]["sha256"],
        "commands": [{"argv": row["argv"], "exit": row["exit_status"]} for row in receipt["commands"]],
        "resolved_rules": bootstrap["resolved_rules"],
    })
    result = triage(sarif, acceptance, triage_receipt, run.root / "stage")
    write_json(out / "triage.json", result)
    base = spec.repository == "openwrt"
    filename = "coverage-base-openwrt.json" if base else "coverage-packages-openwrt.json"
    schema = "ucode-base-openwrt-coverage-v1" if base else "ucode-packages-openwrt-coverage-v1"
    write_json(out / filename, {
        "schema": schema, "source_manifest_sha256": spec.digest,
        "source_commit": spec.commit, "source_tree": spec.tree,
        "configuration_assumptions": profile["configuration_assumptions"],
        "selected": [{**row, "route": routes[row["proposed_installed_path"]],
                      "successful_count": 1, "extraction_error_count": 0} for row in profile["selected"]],
        "excluded": profile["excluded"], "sarif": receipt["sarif"],
        "triage_status": result["status"], "actual_package_installed_bytes_verified": False,
    })
    inconclusive = sum(route["status"] == "inconclusive" for route in routes.values())
    print(f"{result['status']}: {len(expected)} extracted, {inconclusive} inconclusive routes, "
          f"{result['result_count']} findings")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("lock", "manifest", "run_root"):
        parser.add_argument(name, type=Path)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=PROFILES, default="base")
    parser.add_argument("--ubus-inventory", action="store_true",
                        help="write the ubus syntax inventory for base-25-12")
    parser.add_argument("--luci-include-inventory", action="store_true",
                        help="write the include inventory for luci-dec07 with a compatible release")
    args = parser.parse_args()
    run_base(args.lock, args.manifest, args.run_root, args.run_id, PROFILES[args.profile],
             ubus_inventory=args.ubus_inventory, luci_include_inventory=args.luci_include_inventory)


if __name__ == "__main__":
    main()
