"""Stage the exact regular ucode members of pinned OpenWrt 25.12 APKs."""
import hashlib
import json
import shutil
import stat
import subprocess
import sys
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(spec, target):
    subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--max-time", "60",
                    "--retry", "2", "--max-filesize", "8388608", spec["url"],
                    "--output", str(target)], check=True)
    if digest(target) != spec["sha256"]:
        raise ValueError(f"archive digest mismatch: {target.name}")


def stage(config_path, apk, root):
    profiles = json.loads(config_path.read_bytes())
    root.mkdir(mode=0o700, parents=True)
    for name, profile in profiles.items():
        work = root / name
        work.mkdir()
        unpacked = []
        for index, item in enumerate(profile["archives"]):
            archive = work / f"archive-{index}.apk"
            fetch(item, archive)
            target = work / f"unpacked-{index}"
            target.mkdir()
            subprocess.run([str(apk), "extract", "--allow-untrusted", "--no-chown",
                            "--destination", str(target), str(archive)], check=True)
            unpacked.append(target)
        files = []
        for item in profile["files"] + profile["excluded"]:
            source = unpacked[item["archive"]] / item["path"]
            if (not source.is_relative_to(unpacked[item["archive"]])
                    or not source.resolve().is_relative_to(unpacked[item["archive"]].resolve())
                    or not stat.S_ISREG(source.lstat().st_mode)
                    or digest(source) != item["sha256"]):
                raise ValueError(f"package member differs: {item['path']}")
            if item not in profile["files"]:
                continue
            path = work / "stage" / item["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, path)
            files.append(dict(path=item["path"], sha256=item["sha256"], expect_success=True,
                              route=dict(classification="plain", reason=item["reason"],
                                         status="plain_route_selected", inconclusive_reason=None)))
        (work / "stage-oracle.json").write_text(json.dumps(dict(
            schema="ucode-installed-stage-v1", files=files), indent=2) + "\n")
        if "control" in profile:
            control = profile["control"]
            archive = work / "source.tar.zst"
            fetch(control, archive)
            original = subprocess.check_output(["tar", "-xOf", str(archive), control["member"]])
            if hashlib.sha256(original).hexdigest() != control["member_sha256"]:
                raise ValueError("pre-transformation source member differs")
            shutil.copytree(work / "stage", work / "control")
            (work / "control" / control["path"]).write_bytes(original)


if __name__ == "__main__":
    stage(Path(sys.argv[1]), Path(sys.argv[2]).resolve(strict=True), Path(sys.argv[3]))
