"""Signed input still needs a confined, bounded archive namespace."""

import hashlib
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nextcloud_fixture import unpack  # noqa: E402


def bundle(path, extra):
    entries = [("nextcloud/version.php", b"<?php $OC_VersionString = '34.0.2';")]
    entries.extend(extra)
    with tarfile.open(path, "w:bz2") as archive:
        for name, content in entries:
            if isinstance(content, tarfile.TarInfo):
                archive.addfile(content)
            else:
                member = tarfile.TarInfo(name)
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ArchiveTests(unittest.TestCase):
    def test_internal_license_symlink_is_preserved_after_files_are_created(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            link = tarfile.TarInfo("nextcloud/dist/map.license")
            link.type, link.linkname = tarfile.SYMTYPE, "bundle.license"
            archive = root / "input.tar.bz2"
            digest = bundle(archive, [(link.name, link), ("nextcloud/dist/bundle.license", b"owned fixture license")])
            app, metadata = unpack(archive, digest, root)
            self.assertEqual(metadata["internal_symlinks"], 1)
            self.assertTrue((app / "dist/map.license").is_symlink())
            self.assertEqual((app / "dist/map.license").read_bytes(), b"owned fixture license")
            self.assertEqual((app / "dist").stat().st_mode & 0o777, 0o700)

    def test_absolute_parent_link_and_special_members_cannot_escape(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            cases = [("/outside", b"no"), ("nextcloud/../../outside", b"no")]
            for destination in ("../../outside", "/outside"):
                member = tarfile.TarInfo("nextcloud/link")
                member.type, member.linkname = tarfile.SYMTYPE, destination
                cases.append((member.name, member))
            for kind in (tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
                member = tarfile.TarInfo("nextcloud/special")
                member.type, member.linkname = kind, "nextcloud/version.php"
                cases.append((member.name, member))
            for index, case in enumerate(cases):
                with self.subTest(index=index):
                    root = base / str(index)
                    root.mkdir(mode=0o700)
                    archive = root / "input.tar.bz2"
                    digest = bundle(archive, [case])
                    with self.assertRaises(ValueError):
                        unpack(archive, digest, root)
            self.assertFalse((base / "outside").exists())

    def test_link_parent_collision_is_rejected_before_following_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            member = tarfile.TarInfo("nextcloud/nested")
            member.type, member.linkname = tarfile.SYMTYPE, "target"
            archive = root / "input.tar.bz2"
            digest = bundle(archive, [(member.name, member), ("nextcloud/nested/file", b"owned"),
                                      ("nextcloud/target/keep", b"separate")])
            with self.assertRaises(FileExistsError):
                unpack(archive, digest, root)
            self.assertFalse((root / "nextcloud/target/file").exists())

    def test_existing_application_config_and_wrong_digest_are_not_executed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "input.tar.bz2"
            digest = bundle(archive, [("nextcloud/config/config.php", b"not a disposable installation")])
            with self.assertRaises(ValueError):
                unpack(archive, "0" * 64, root)
            self.assertFalse((root / "nextcloud").exists())
            with self.assertRaises(ValueError):
                unpack(archive, digest, root)


if __name__ == "__main__":
    unittest.main()
