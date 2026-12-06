"""Read the two files needed from the pinned LibreSpeed artifact."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("archive", type=Path)
parser.add_argument("sha256")
parser.add_argument("output", type=Path)
args = parser.parse_args()

with args.archive.open("rb") as archive:
    if hashlib.file_digest(archive, "sha256").hexdigest() != args.sha256:
        raise SystemExit("artifact ZIP digest mismatch")

limits = {"retained/librespeed-common.ipk": 16 * 1024 * 1024,
          "byte-comparison.json": 1024 * 1024}
data = {}
with zipfile.ZipFile(args.archive) as archive:
    for name, limit in limits.items():
        matches = [entry for entry in archive.infolist() if entry.filename == name]
        if len(matches) != 1:
            raise SystemExit(f"unexpected member multiplicity for {name}")
        entry = matches[0]
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if (entry.is_dir() or kind not in (0, stat.S_IFREG)
                or not 0 < entry.file_size <= limit):
            raise SystemExit(f"unsafe member metadata for {name}")
        with archive.open(entry) as member:
            data[name] = member.read(limit + 1)
        if len(data[name]) != entry.file_size:
            raise SystemExit(f"size mismatch for {name}")

comparison = json.loads(data["byte-comparison.json"])
ipk = data["retained/librespeed-common.ipk"]
if (comparison["status"] != "PASS" or
        hashlib.sha256(ipk).hexdigest() !=
        comparison["packages"]["librespeed-common"]["ipk"]["sha256"]):
    raise SystemExit("comparison does not attest the retained IPK bytes")
args.output.mkdir(mode=0o700)
for name, contents in data.items():
    with (args.output / Path(name).name).open("xb") as stream:
        stream.write(contents)
