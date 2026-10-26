"""Signed input still needs a confined, bounded archive namespace."""

import hashlib
import io
from email.message import Message
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nextcloud_fixture import Fixture, unpack  # noqa: E402
from check_nextcloud import Page, dav_response, public_location, session_cookie_flags  # noqa: E402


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


class ApplicationOracleTests(unittest.TestCase):
    def test_public_origin_and_dav_href_cannot_be_hidden_by_status_or_size(self):
        for location in ("http://public.test/login", "https://public.test:23456/login",
                         "https://private.test/login", "https://user@public.test/login", "//private.test/"):
            with self.subTest(location=location), self.assertRaises(ValueError):
                public_location(location)
        self.assertEqual(public_location("/index.php/login?clear=true").path, "/index.php/login")
        def xml(href, length):
            return ('<d:multistatus xmlns:d="DAV:"><d:response><d:href>' + href + '</d:href>'
                    '<d:propstat><d:prop><d:getcontentlength>' + str(length) + '</d:getcontentlength>'
                    '<d:getetag>owned</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status>'
                    '</d:propstat></d:response></d:multistatus>').encode()
        dav_response(xml("/remote.php/dav/files/fixture/test%20file", 37), "/remote.php/dav/files/fixture/test file", 37)
        with self.assertRaises(AssertionError):
            dav_response(xml("/remote.php/dav/files/other/test%20file", 37), "/remote.php/dav/files/fixture/test file", 37)
        with self.assertRaises(AssertionError):
            dav_response(xml("/remote.php/dav/files/fixture/test%20file", 38), "/remote.php/dav/files/fixture/test file", 37)

    def test_token_and_cookie_flags_are_checked_without_comparing_secrets(self):
        self.assertEqual(Page(b'<head data-requesttoken="test&amp;token">').token, "test&token")
        for page in (b'<head>', b'<body data-requesttoken="wrong-element">',
                     b'<head data-requesttoken="a" data-requesttoken="b">'):
            with self.assertRaises(ValueError):
                Page(page)
        for missing in (None, "Secure", "HttpOnly", "SameSite=Lax"):
            fields = Message()
            flags = ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"]
            for name in ("ocinstance", "oc_sessionPassphrase"):
                fields.add_header("Set-Cookie", name + "=arbitrary; " + "; ".join(f for f in flags if f != missing))
            if missing is None:
                session_cookie_flags(fields)
            else:
                with self.assertRaises(AssertionError):
                    session_cookie_flags(fields)

    def test_console_whole_deadline_reaps_its_child(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "ini.d").mkdir()
            fake_php = root / "php"
            fake_php.write_text("#!" + sys.executable + "\nimport time\ntime.sleep(30)\n")
            fake_php.chmod(0o700)
            fixture = Fixture.__new__(Fixture)
            fixture.root = fixture.app = fixture.output = root
            fixture.php, fixture.ini, fixture.driver = fake_php, root / "php.ini", root / "driver.php"
            children = []
            real_popen = subprocess.Popen
            def start(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                children.append(child)
                child.communicate = lambda *_args, **_kwargs: (_ for _ in ()).throw(TimeoutError("whole deadline"))
                return child
            with patch("nextcloud_fixture.subprocess.Popen", side_effect=start):
                with self.assertRaisesRegex(TimeoutError, "whole deadline"):
                    fixture.console("deadline", {"args": []})
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
            self.assertTrue(children[0].stdin.closed)
            self.assertTrue((root / "console-deadline.log").is_file())


if __name__ == "__main__":
    unittest.main()
