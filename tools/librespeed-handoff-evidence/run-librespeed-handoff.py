"""Run a verified installed-byte stage through the consumer's released runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sys

from tools.r3_linux_handoff import Run, bootstrap_verified_release, pinned
from tools.r25_package_handoff import verify_bundle_inputs

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("stage_root", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("run_id")
args = parser.parse_args()

if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
    raise SystemExit("handoff requires Linux x86_64")

lock = json.loads(Path("docs/r3-release-lock.json").read_bytes())
package_lock = json.loads(Path("docs/r25-package-lock.json").read_bytes())
pinned(lock)
if lock["release"]["tag"] != "v0.1.0-rc.2":
    raise SystemExit("unexpected release tag")

stage = args.stage_root.resolve(strict=True)
oracle = stage / "stage-oracle.json"
files = json.loads(oracle.read_bytes())["files"]
wanted = {
    "usr/libexec/librespeed-aggregate": "ba7027b4bb6b6971ec8102a46ca0bea76b630670d0a625236a3682be744fdff4",
    "usr/share/rpcd/ucode/librespeed.uc": "921964c56638793e539a67644b0de849eeaf27c2fb858d346a438552ef7641b9",
}
if len(files) != len(wanted) or {row["path"]: row["sha256"] for row in files} != wanted:
    raise SystemExit("stage oracle differs from source-derived member expectations")

run = Run(args.output.resolve(), args.run_id)
for key in ("GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
    run.env.pop(key, None)
release_env = {**run.env, "GH_TOKEN": os.environ["GH_TOKEN"], "GH_PROMPT_DISABLED": "1"}
bootstrap = bootstrap_verified_release(run, lock, release_env=release_env)
bundle, cli, cli_archive = verify_bundle_inputs(run.root, lock, package_lock)
producer = run.root / "producer"
run.call("librespeed-actual-ipk", [sys.executable, "-B", bundle / "runner/run-installed-stage.py",
         "--bundle", bundle, "--bundle-sha256", lock["release"]["manifest_sha256"],
         "--codeql", cli, "--codeql-archive", cli_archive, "--stage", stage / "stage",
         "--oracle", oracle, "--output", producer])

receipt = json.loads((producer / "receipt.json").read_bytes())
if receipt["successful_files"] != dict.fromkeys(wanted, 1) or receipt["extraction_errors"]:
    raise SystemExit("unexpected LibreSpeed extraction result")
if receipt["stage_files"] != wanted:
    raise SystemExit("processed stage differs from the verified package")
routing = (producer / "output/routing.json").read_bytes()
routes = json.loads(routing)["decisions"]
keys = ("classification", "reason", "status", "inconclusive_reason")
actual_routes = {row["installed_path"]: {key: row.get(key) for key in keys} for row in routes}
if (hashlib.sha256(routing).hexdigest() != receipt["routing_sha256"]
        or len(routes) != len(files) or actual_routes != {row["path"]: row["route"] for row in files}):
    raise SystemExit("producer routing differs from verified stage oracle")
raw = (producer / "output/default-suite.sarif").read_bytes()
if hashlib.sha256(raw).hexdigest() != receipt["sarif"]["sha256"]:
    raise SystemExit("SARIF digest differs from producer receipt")
sarif = json.loads(raw)
if sarif.get("version") != "2.1.0" or receipt["sarif"]["rule_ids"] != ["ucode/m4/direct-rpc-shell-word"]:
    raise SystemExit("SARIF schema or rule descriptor differs")
print(json.dumps({"producer": bootstrap["producer"], "successful_files": receipt["successful_files"],
                  "sarif": receipt["sarif"]}, indent=2))
