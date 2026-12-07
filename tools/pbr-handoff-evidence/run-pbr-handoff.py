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
    "lib/pbr/pbr.uc": "a568639f3bc25ab6d8f9412123741ec19ad237f8dda7aca51f7f53d3779835ae",
    "lib/pbr/pkg.uc": "4e9bea6aa2b07548b1e78c6d1617450c30b8f412f5272de49161489533a06163",
    "lib/pbr/cli.uc": "660c00d1d8f550d7a0691e9e783ad86f21b5c28a2af835d7bb1069aa36b6eed3",
    "lib/pbr/sys.uc": "422b4054391877a909b4613cc33c4566b932d37e6edf8e87a0f7944470b8f7f6",
    "lib/pbr/validators.uc": "c607714c1eec6e1f389bf22a9476a47c0beb836dd24602ddcc92aeb6b58ebca0",
    "lib/pbr/output.uc": "6f02c400e049d4cba5d5f438588fc99ea79d62dd6a091f89dbe945283bd7f845",
    "lib/pbr/config.uc": "adf1d8dc85dbdac2c451995fd63f2dffa89ace056046267f182ffbbdabf24ee3",
    "lib/pbr/platform.uc": "ea1d006f7c288e133ce713bc62c7aba72f80d793078b5d6a344379c2f3c3c0e6",
    "lib/pbr/network.uc": "19dc7bc9e32266567d2c56863f953014274fefb0b4807029820aeeac01ad6bf3",
    "lib/pbr/nft.uc": "7444a791c41b0e4b699e961375e96b597e0e4151bd96d5520a684341bf2f0a54",
    "usr/share/pbr/pbr.user.aws.uc": "3c2a86ef077cbcc3d73ec19e2b2fd114a57709937eb5f87fccd3aec3939efa31",
    "usr/share/pbr/pbr.user.netflix.uc": "e42aec793e0d66f5d33e66e3b924b95deb76b24c6598f67836a5a73094862070"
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
run.call("pbr-actual-ipk", [sys.executable, "-B", bundle / "runner/run-installed-stage.py",
         "--bundle", bundle, "--bundle-sha256", lock["release"]["manifest_sha256"],
         "--codeql", cli, "--codeql-archive", cli_archive, "--stage", stage / "stage",
         "--oracle", oracle, "--output", producer])

receipt = json.loads((producer / "receipt.json").read_bytes())
if receipt["successful_files"] != dict.fromkeys(wanted, 1) or receipt["extraction_errors"]:
    raise SystemExit("unexpected PBR extraction result")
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
