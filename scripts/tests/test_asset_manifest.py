import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.build_asset_manifest import build


class AssetManifestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "public"
        self.output = Path(temp.name) / "release"
        self.root.mkdir()
        self.data = b"example body" * 100
        self.name = "app." + hashlib.sha256(self.data).hexdigest() + ".js"
        self.original = self.root / self.name
        self.original.write_bytes(self.data)
        self.original.chmod(0o444)
        (self.root / "alias").symlink_to(self.original)
        self.root.chmod(0o555)

    def tearDown(self):
        self.root.chmod(0o700)
        if self.output.exists():
            self.output.chmod(0o700)

    def test_build_verifies_contents_and_writes_read_only_release(self):
        build(self.root, self.output, [self.name], immutable=True)
        entry = json.loads((self.output / "manifest.json").read_bytes())["entries"][0]
        self.assertTrue(entry["immutable"])
        encoded = (self.output / (entry["gzip"]["sha256"] + ".gzip")).read_bytes()
        self.assertEqual(gzip.decompress(encoded), self.data)
        self.assertEqual(entry["identity"]["ino"], self.original.stat().st_ino)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o500)
        with self.assertRaises(FileExistsError):
            build(self.root, self.output, [self.name])

    def test_rejects_writable_original_symlinks_and_output_in_public_tree(self):
        with self.assertRaises(ValueError):
            build(self.root, self.root / "private", [self.name])
        with self.assertRaises(OSError):
            build(self.root, self.output, ["alias"])
        self.original.chmod(0o644)
        with self.assertRaises(ValueError):
            build(self.root, self.output.with_name("another"), [self.name])
