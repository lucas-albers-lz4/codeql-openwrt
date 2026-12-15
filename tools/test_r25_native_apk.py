import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from tools.r25_native_apk import FIXTURES, PACKAGE_IDS, read_oracle, read_pinned, verify_stage


class NativeApkFixtureTest(unittest.TestCase):
    def test_checked_in_indexes_archives_and_oracles_match_lock(self):
        lock = json.loads((FIXTURES / "lock.json").read_text())
        self.assertEqual(set(lock["packages"]), set(PACKAGE_IDS))
        read_pinned(FIXTURES / "openwrt-25.12.pem", lock["key_sha256"])
        expected = {
            "luci-base": (79, 18, 8),
            "wifi-scripts": (32, 17, 0),
            "luci-app-adblock-fast": (10, 1, 0),
            "luci-mod-status": (34, 1, 1),
        }
        for name in PACKAGE_IDS:
            with self.subTest(package=name):
                profile = lock["packages"][name]
                root = FIXTURES / name
                read_pinned(root / "packages.adb", profile["index_sha256"])
                read_pinned(root / profile["archive"]["name"], profile["archive"]["sha256"])
                _, _, rows = read_oracle(root, profile)
                self.assertEqual((len(rows), sum(row["expect_success"] for row in rows.values()),
                                  sum(row["route"]["classification"] == "markup" for row in rows.values())),
                                 expected[name])

    def test_wrong_bytes_and_file_aliases_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            file = root / "archive.apk"
            file.write_bytes(b"wrong fixture")
            with self.assertRaisesRegex(RuntimeError, "fixture digest differs"):
                read_pinned(file, hashlib.sha256(b"right fixture").hexdigest())
            alias = root / "alias.apk"
            alias.symlink_to(file)
            with self.assertRaisesRegex(RuntimeError, "bounded regular fixture"):
                read_pinned(alias, hashlib.sha256(file.read_bytes()).hexdigest())
            alias.unlink()
            os.link(file, alias)
            with self.assertRaisesRegex(RuntimeError, "bounded regular fixture"):
                read_pinned(file, hashlib.sha256(file.read_bytes()).hexdigest())

    def test_stage_requires_exact_regular_members(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            expected = {"source.uc": {"sha256": hashlib.sha256(b"source").hexdigest()}}
            with self.assertRaisesRegex(RuntimeError, "missing expected files"):
                verify_stage(root, expected)
            (root / "source.uc").write_bytes(b"source")
            verify_stage(root, expected)
            (root / "unexpected.uc").symlink_to(root / "source.uc")
            with self.assertRaisesRegex(RuntimeError, "unexpected package member"):
                verify_stage(root, expected)
