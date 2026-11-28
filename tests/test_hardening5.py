"""Regression tests for the fifth pass: folder data streams and folders left after a wipe."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from safedatatransfer.common import winfs
from safedatatransfer.local_drop import protocol
from safedatatransfer.usb_vault import transfer, vault, wipe

PW = "correct horse battery"


def _quiet(_m: str) -> None:
    pass


def _ntfs(path: Path) -> bool:
    return winfs.filesystem(path).upper() == "NTFS"


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class FolderStreamTests(unittest.TestCase):
    """NTFS folders can hold data streams too. The vault copies only file streams, so a
    stick with folder streams must never count as safely copied (it would be wiped)."""

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.t = Path(self._t.name)
        if not _ntfs(self.t):
            self.skipTest("needs an NTFS temp folder")
        self.src = self.t / "stick"
        (self.src / "docs").mkdir(parents=True)
        (self.src / "docs" / "a.txt").write_text("hello")

    def tearDown(self):
        self._t.cleanup()

    def test_folder_stream_makes_copy_fail(self):
        with open(f"{self.src / 'docs'}:hidden", "w") as f:
            f.write("data on a folder")
        r = vault.create_vault(self.src, self.t / "v", PW, log=_quiet, scrypt_n=2**14)
        self.assertFalse(r.ok)
        self.assertTrue(any("docs" in e and "hidden" in e for e in r.errors))
        self.assertTrue(any("hidden" in p for p in vault.unverified_files(self.src, r.files)))

    def test_root_folder_stream_makes_copy_fail(self):
        with open(f"{self.src}:hidden", "w") as f:
            f.write("data on the root")
        r = vault.create_vault(self.src, self.t / "v", PW, log=_quiet, scrypt_n=2**14)
        self.assertFalse(r.ok)

    def test_folder_stream_added_after_copy_blocks_wipe(self):
        r = vault.create_vault(self.src, self.t / "v", PW, log=_quiet, scrypt_n=2**14)
        self.assertTrue(r.ok, r.errors)
        self.assertEqual(vault.unverified_files(self.src, r.files, rehash=True), [])
        with open(f"{self.src / 'docs'}:late", "w") as f:
            f.write("added after the copy")
        self.assertTrue(vault.unverified_files(self.src, r.files))

    def test_wipe_removes_folder_and_root_streams(self):
        with open(f"{self.src / 'docs'}:hidden", "w") as f:
            f.write("x" * 5000)
        with open(f"{self.src}:hidden", "w") as f:
            f.write("y" * 5000)
        self.assertEqual(wipe.wipe_files(self.src, log=_quiet), [])
        self.assertEqual(list(self.src.iterdir()), [])
        self.assertEqual(winfs.list_streams(self.src), [])


class WipeKeepsFolderNameTests(unittest.TestCase):
    def test_folder_with_unwipeable_file_is_not_renamed(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "photos").mkdir()
            (root / "photos" / "locked.jpg").write_text("x")
            (root / "photos" / "ok.jpg").write_text("y")
            real = wipe.overwrite_and_delete

            def failing(p, *a, **k):
                if p.name == "locked.jpg":
                    raise PermissionError("in use")
                return real(p, *a, **k)

            with mock.patch.object(wipe, "overwrite_and_delete", failing):
                errors = wipe.wipe_files(root, log=_quiet)
            self.assertTrue(errors)
            self.assertEqual(sorted(p.relative_to(root).as_posix() for p in root.rglob("*")),
                             ["photos", "photos/locked.jpg"])


class CodeDigitsTests(unittest.TestCase):
    def test_codes_typed_with_other_digit_forms_give_the_same_key_input(self):
        ascii_code = protocol.normalize_code("482-913")
        self.assertEqual(ascii_code, b"482913")
        self.assertEqual(protocol.normalize_code("４８２－９１３"), ascii_code)
        self.assertEqual(protocol.normalize_code("٤٨٢ ٩١٣"), ascii_code)
        with self.assertRaises(ValueError):
            protocol.normalize_code("48291")


def _long(p: Path) -> str:
    # \\?\ prefix: bypasses Windows name rewriting, like Linux writing to a FAT stick
    return chr(92) * 2 + "?" + chr(92) + str(p)


class RewrittenNameTests(unittest.TestCase):
    def test_names_windows_rewrites(self):
        for name in ("a.", "a ", "a. .", "CON", "con.txt", "COM1", "LPT¹.log", "NUL"):
            self.assertTrue(transfer.windows_rewrites(name), name)
        for name in ("a", "a.txt", ".hidden", "CONFIG.SYS", "COM10", "console", "nul_x"):
            self.assertFalse(transfer.windows_rewrites(name), name)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_trailing_dot_file_is_not_vaulted_as_another_files_content(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t).resolve()
            src = t / "stick"
            (src / "dir").mkdir(parents=True)
            open(_long(src / "a"), "w").write("plain a")
            open(_long(src / "a."), "w").write("secret only in a-dot")
            open(_long(src / "b "), "w").write("secret only in b-space")
            open(_long(src / "dir" / "x"), "w").write("x")
            os.mkdir(_long(src / "dir."))
            open(_long(src / "dir." / "y"), "w").write("only in dir-dot")
            try:
                r = vault.create_vault(src, t / "v", PW, log=_quiet, scrypt_n=2**14)
                self.assertFalse(r.ok)
                for bad in ("a.", "b ", "dir."):
                    self.assertTrue(any(f"{src / bad}:" in e for e in r.errors), bad)
                # Before the fix "a." was vaulted (as verified) with the content of "a",
                # and "dir./y" was really dir/y's content.
                self.assertEqual(sorted(f.path for f in r.files), ["a", "dir/x"])
                self.assertTrue(vault.unverified_files(src, r.files))
            finally:
                shutil.rmtree(_long(src), ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
