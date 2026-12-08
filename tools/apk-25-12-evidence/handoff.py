"""Run immutable rc.2 on the checked APK stages and verify its receipts."""
import hashlib
import importlib.util
import json
import os
import pathlib
import sys

from tools.r25_package_handoff import verify_bundle_inputs
from tools.r3_linux_handoff import Run, bootstrap_verified_release, pinned


def audit(root, run_id):
    root = root.resolve(strict=True)
    lock = json.loads(pathlib.Path("docs/r3-release-lock.json").read_bytes())
    package_lock = json.loads(pathlib.Path("docs/r25-package-lock.json").read_bytes())
    pinned(lock)
    assert lock["release"]["tag"] == "v0.1.0-rc.2"
    run = Run(root / "handoff", run_id)
    for key in ("GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
        run.env.pop(key, None)
    release_env = {**run.env, "GH_TOKEN": os.environ["GH_TOKEN"], "GH_PROMPT_DISABLED": "1"}
    bootstrap = bootstrap_verified_release(run, lock, release_env=release_env)
    bundle, cli, archive = verify_bundle_inputs(run.root, lock, package_lock)
    runner = bundle / "runner/run-installed-stage.py"
    spec = importlib.util.spec_from_file_location("released_stage", runner)
    released = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(released)
    results = dict(producer=bootstrap["producer"], profiles={})
    for name in ("owut", "ufp"):
        stage = root / name
        oracle = stage / "stage-oracle.json"
        entries = json.loads(oracle.read_bytes())["files"]
        wanted = {e["path"]: e["sha256"] for e in entries}
        if name == "owut":
            try:
                released.load_oracle(oracle, stage / "control")
            except (RuntimeError, ValueError, SystemExit) as error:
                if str(error) != "stage digest mismatch: usr/bin/owut":
                    raise
                results["control_rejection"] = str(error)
            else:
                raise ValueError("pre-transformation source was accepted")
        output = run.root / name
        run.call(name, [sys.executable, "-B", runner, "--bundle", bundle,
                        "--bundle-sha256", lock["release"]["manifest_sha256"],
                        "--codeql", cli, "--codeql-archive", archive, "--stage", stage / "stage",
                        "--oracle", oracle, "--output", output])
        receipt = json.loads((output / "receipt.json").read_bytes())
        assert receipt["successful_files"] == dict.fromkeys(wanted, 1)
        assert receipt["stage_files"] == wanted and receipt["extraction_errors"] == []
        raw = (output / "output/routing.json").read_bytes()
        assert hashlib.sha256(raw).hexdigest() == receipt["routing_sha256"]
        routes = json.loads(raw)["decisions"]
        keys = ("classification", "reason", "status", "inconclusive_reason")
        assert len(routes) == len(entries)
        assert {r["installed_path"]: {k: r.get(k) for k in keys} for r in routes} == {
            e["path"]: e["route"] for e in entries}
        sarif_data = (output / "output/default-suite.sarif").read_bytes()
        assert hashlib.sha256(sarif_data).hexdigest() == receipt["sarif"]["sha256"]
        sarif = json.loads(sarif_data)
        descriptors = sorted(d["id"] for r in sarif["runs"] for d in r["tool"]["driver"]["rules"])
        assert sarif["version"] == "2.1.0"
        assert descriptors == receipt["sarif"]["rule_ids"] == ["ucode/m4/direct-rpc-shell-word"]
        assert sum(len(r["results"]) for r in sarif["runs"]) == receipt["sarif"]["result_count"]
        results["profiles"][name] = dict(successful_files=receipt["successful_files"], sarif=receipt["sarif"])
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    audit(pathlib.Path(sys.argv[1]), sys.argv[2])
