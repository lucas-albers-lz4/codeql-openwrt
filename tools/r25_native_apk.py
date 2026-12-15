"""Qualify pinned OpenWrt 25.12 APK members with the released ucode bundle."""

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from tools.r25_package_handoff import require_real_dir, verify_bundle_inputs, verify_coverage
from tools.r25_package_stage import validate_oracle
from tools.r3_linux_handoff import ROOT, Run, bootstrap_verified_release, digest, need, pinned, write_json


FIXTURES = ROOT / "evidence/native-apk-25-12"
PACKAGE_IDS = ("luci-base", "wifi-scripts", "luci-app-adblock-fast", "luci-mod-status")
MAX_FIXTURE_BYTES = 2 * 1024 * 1024


def read_pinned(path: Path, sha256: str) -> bytes:
    """Read a fixed checkout fixture before handing its bytes to any parser."""
    metadata = path.lstat()
    need(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1 and
         path.resolve(strict=True) == path and metadata.st_size <= MAX_FIXTURE_BYTES,
         f"expected a bounded regular fixture: {path.name}")
    data = path.read_bytes()
    need(hashlib.sha256(data).hexdigest() == sha256, f"fixture digest differs: {path.name}")
    return data


def read_oracle(fixture: Path, profile: dict) -> tuple[bytes, dict, dict[str, dict]]:
    spec = profile["oracle"]
    raw = read_pinned(fixture / "oracle.json", spec["sha256"])
    oracle, members = validate_oracle(raw, spec["sha256"], profile)
    return raw, oracle, members


def verify_stage(stage: Path, expected: dict[str, dict]) -> None:
    require_real_dir(stage)
    observed = set()
    for entry in stage.rglob("*"):
        metadata = entry.lstat()
        if stat.S_ISDIR(metadata.st_mode):
            continue
        relative = entry.relative_to(stage).as_posix()
        need(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1 and relative in expected,
             f"unexpected package member: {relative}")
        need(digest(entry) == expected[relative]["sha256"], f"package member bytes differ: {relative}")
        observed.add(relative)
    need(observed == set(expected), "package stage is missing expected files")


def stage_apk(run: Run, apk: Path, fixture_root: Path, keys: Path, package_id: str,
              profile: dict, expected: dict[str, dict]) -> Path:
    fixture = fixture_root / package_id
    name = profile["archive"]["name"]
    need(Path(name).name == name and name.endswith(".apk"), "invalid pinned APK name")
    index_data = read_pinned(fixture / "packages.adb", profile["index_sha256"])
    archive_data = read_pinned(fixture / name, profile["archive"]["sha256"])
    work = run.root / "fixtures" / package_id
    work.mkdir(mode=0o700)
    index = work / "packages.adb"
    index.write_bytes(index_data)
    archive = work / name
    archive.write_bytes(archive_data)
    repositories = work / "repositories"
    repositories.write_text(index.as_uri() + "\n", encoding="utf-8")
    apk_root = work / "root"
    apk_root.mkdir(mode=0o700)
    fetched = work / "fetched"
    fetched.mkdir(mode=0o700)
    global_args = [apk, "--root", apk_root, "--keys-dir", keys, "--arch", "x86_64",
                   "--no-cache", "--repositories-file", repositories]
    run.call(f"{package_id}-verify-index", [*global_args, "verify", index])
    run.call(f"{package_id}-verify-archive", [*global_args, "fetch", "--output", fetched, package_id])
    need(list(fetched.iterdir()) == [fetched / name], f"unexpected fetched APK set: {package_id}")
    verified = fetched / name
    read_pinned(verified, profile["archive"]["sha256"])

    stage = run.root / "stages" / package_id
    stage.mkdir(mode=0o700)
    # Authentication comes from the signed index and its verified package fetch.
    # Archive extraction itself does not install packages or execute scripts.
    run.call(f"{package_id}-extract", [*global_args, "--allow-untrusted", "extract", "--no-chown",
                                      "--destination", stage, verified])
    verify_stage(stage, expected)
    return stage


def qualify(apk: Path, run_root: Path, run_id: str) -> None:
    lock_path = ROOT / "docs/r3-release-lock.json"
    lock = json.loads(lock_path.read_bytes())
    pinned(lock)
    fixture_lock = FIXTURES / "lock.json"
    fixtures = json.loads(fixture_lock.read_bytes())
    need(fixtures["release_series"] == "25.12" and set(fixtures["packages"]) == set(PACKAGE_IDS),
         "unexpected native package scope")
    parent = require_real_dir(run_root.parent)
    need(run_root == parent / run_root.name and not run_root.is_symlink() and
         shutil.disk_usage(parent).free >= 15 * 1024**3,
         "native APK qualification requires a fresh run path and 15 GiB free")
    consumer_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    need(not subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT),
         "consumer checkout must be clean")
    run = Run(run_root, run_id)
    run.env = {key: run.env[key] for key in ("PATH", "HOME", "TMPDIR", "XDG_CACHE_HOME", "CODEQL_PLATFORM")}
    release_env = {**run.env, "GH_TOKEN": os.environ["GH_TOKEN"], "GH_PROMPT_DISABLED": "1"}
    for name in ("fixtures", "keys", "stages", "oracles", "producer-runs"):
        (run.root / name).mkdir(mode=0o700)
    keys = run.root / "keys"
    key_name = "openwrt-25.12.pem"
    (keys / key_name).write_bytes(read_pinned(FIXTURES / key_name, fixtures["key_sha256"]))
    write_json(run.root / "preflight.json", {
        "run_id": run_id, "consumer_head": consumer_head,
        "fixture_lock_sha256": digest(fixture_lock), "release_lock_sha256": digest(lock_path),
        "apk_reader_sha256": digest(apk),
    })
    run.call("apk-reader-version", [apk, "--version"])
    oracles = {}
    for package_id in PACKAGE_IDS:
        profile = fixtures["packages"][package_id]
        raw_oracle, oracle, members = read_oracle(FIXTURES / package_id, profile)
        oracles[package_id] = oracle
        oracle_path = run.root / "oracles" / f"{package_id}.json"
        oracle_path.write_bytes(raw_oracle)
        stage_apk(run, apk, FIXTURES, keys, package_id, profile, members)

    bootstrap = bootstrap_verified_release(run, lock, release_env=release_env)
    bundle, codeql, codeql_archive = verify_bundle_inputs(run.root, lock, fixtures)
    runner = bundle / "runner/run-installed-stage.py"
    results = {}
    for package_id in PACKAGE_IDS:
        output = run.root / "producer-runs" / package_id
        run.call(f"{package_id}-producer", [sys.executable, "-B", runner,
                 "--bundle", bundle, "--bundle-sha256", lock["release"]["manifest_sha256"],
                 "--codeql", codeql, "--codeql-archive", codeql_archive,
                 "--stage", run.root / "stages" / package_id,
                 "--oracle", run.root / "oracles" / f"{package_id}.json", "--output", output])
        results[package_id] = verify_coverage(package_id, fixtures["packages"][package_id],
                                              oracles[package_id], output, lock, profile_set="native-apk")
    write_json(run.root / "result.json", {"run_id": run_id, "consumer_head": consumer_head,
                                        "producer": bootstrap["producer"], "packages": results})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("run_root", type=Path)
    parser.add_argument("run_id")
    args = parser.parse_args()
    qualify(args.apk.resolve(strict=True), args.run_root, args.run_id)


if __name__ == "__main__":
    main()
