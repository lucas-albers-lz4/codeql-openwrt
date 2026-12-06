#!/usr/bin/env python3
"""Make a released-runner input from independently checked IPK member bytes."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def main():
    parser = argparse.ArgumentParser()
    for flag in ("comparator", "oracle", "archive", "comparison", "output"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    parser.add_argument("--package", choices=("uvol", "librespeed-common"), required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("compare_ipk", args.comparator)
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)

    oracle = read_json(args.oracle)
    package = oracle["packages"][args.package]
    receipt = read_json(args.comparison)
    require(receipt["status"] == "PASS", "comparison did not pass")
    require(receipt["oracle_sha256"] == digest(args.oracle.read_bytes()), "oracle digest mismatch")
    require(receipt["packages_feed"] == oracle["sources"]["packages"]["commit"], "feed pin mismatch")
    report = receipt["packages"][args.package]
    raw = args.archive.read_bytes()
    require(digest(raw) == report["ipk"]["sha256"], "IPK digest mismatch")
    control = {"Package": args.package, "Version": package["version"], "Architecture": package["architecture"]}
    require(compare.control_fields(raw) == report["ipk"]["control"] == control, "IPK metadata mismatch")
    entries, bodies = compare.read_data_members(raw)
    expected = {row["member_path"]: row for row in package["ucode_members"]}
    actual = {row["member_path"]: row for row in report["ipk_ucode_members"]}
    require(len(expected) == len(package["ucode_members"]) == len(actual) ==
            len(report["ipk_ucode_members"]), "duplicate or missing report identity")
    require(expected.keys() == actual.keys(), "reported member paths differ")
    compare.require_ucode_member_set(entries, set(expected), "retained IPK")
    for control in package.get("non_ucode_controls", []):
        path = control["member_path"]
        require(path not in expected, "non-ucode control is selected")
        require(entries[path]["kind"] == "regular" and
                entries[path]["mode"] == control["member_mode"] and
                digest(bodies[path]) == control["expected_sha256"],
                f"non-ucode control identity differs: {path}")
    stage_rows = []
    for path, row in expected.items():
        canonical = PurePosixPath(path)
        require(not canonical.is_absolute() and ".." not in canonical.parts and
                canonical.as_posix() == path, "unsafe oracle member path")
        require(entries[path]["kind"] == "regular", "member is not regular")
        require(digest(bodies[path]) == row["expected_sha256"] == actual[path]["member_sha256"],
                f"member digest mismatch: {path}")
        require(entries[path]["mode"] == row["member_mode"] == actual[path]["member_mode"],
                f"member mode mismatch: {path}")
        if path.startswith("usr/share/rpcd/ucode/"):
            reason = "rpcd_raw_mode_full_path"
        elif path.endswith(".uc"):
            reason = "ucode_extension"
        else:
            line = bodies[path].splitlines()[0].split()
            require(line == [b"#!/usr/bin/env", b"ucode"] or line[:1] == [b"#!/usr/bin/ucode"],
                    "unexpected extensionless member")
            reason = "ucode_shebang"
        stage_rows.append({"path": path, "sha256": row["expected_sha256"], "expect_success": True,
                           "route": {"classification": "plain", "reason": reason,
                                     "status": "plain_route_selected", "inconclusive_reason": None}})
    args.output.mkdir(mode=0o700)
    for row in stage_rows:
        path = args.output / "stage" / row["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(bodies[row["path"]])
        path.chmod(int(expected[row["path"]]["member_mode"], 8))
    (args.output / "stage-oracle.json").write_text(
        json.dumps({"schema": "ucode-installed-stage-v1", "files": stage_rows}, indent=2) + "\n")


if __name__ == "__main__":
    main()
