"""Seeing what arrived: previews (picture / first lines / zip list), the list printed after
`sdt drop receive`, `sdt preview`, and the received list + preview in the UI's Drop tab."""

import asyncio
import io
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from safedatatransfer.common import preview as pv
from safedatatransfer.local_drop import commands as drop

CODE = "482-913"


def png(path: Path, w: int, h: int, top=(255, 0, 0), bottom=(0, 0, 255)) -> Path:
    """A real PNG: top half one colour, bottom half another."""
    rows = b"".join(b"\x00" + bytes(top if y < h // 2 else bottom) * w for y in range(h))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                     + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
    return path


def plain(renderable, width=100) -> str:
    from rich.console import Console
    con = Console(file=io.StringIO(), width=width, color_system=None, legacy_windows=False)
    con.print(renderable)
    return con.file.getvalue()


class DescribeTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.t = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()

    def test_text_shows_first_lines_without_escape_codes(self):
        f = self.t / "notes.txt"
        f.write_text("hello\n\x1b[2J\x1b]0;evil\x07second\tline\n" + "x\n" * 100, encoding="utf-8")
        p = pv.describe(f)
        self.assertEqual(p.kind, "Text")
        self.assertEqual(p.lines[0], "hello")
        self.assertNotIn("\x1b", "".join(p.lines))   # no terminal tricks from a received file
        self.assertNotIn("\x07", "".join(p.lines))
        self.assertEqual(len(p.lines), 40)
        self.assertIn("hello", plain(pv.render(p)))

    def test_utf16_and_latin1_text(self):
        (self.t / "a.log").write_bytes("Grüße\r\nzwei".encode("utf-16"))
        self.assertEqual(pv.describe(self.t / "a.log").lines, ["Grüße", "zwei"])
        (self.t / "b.txt").write_bytes("Café crème".encode("cp1252") * 3)
        self.assertIn("Café", pv.describe(self.t / "b.txt").lines[0])

    def test_unknown_text_file_is_recognized_binary_is_not(self):
        (self.t / "README").write_text("just text")
        self.assertEqual(pv.describe(self.t / "README").kind, "Text")
        (self.t / "blob.bin").write_bytes(bytes(range(256)) * 10)
        p = pv.describe(self.t / "blob.bin")
        self.assertIsNone(p.lines)
        self.assertEqual(p.kind, "File")
        self.assertIn("No preview", plain(pv.render(p)))

    def test_image_sizes_from_headers(self):
        self.assertEqual(pv.image_size(png(self.t / "a.png", 7, 5)), (7, 5))
        (self.t / "b.gif").write_bytes(b"GIF89a" + struct.pack("<HH", 320, 200) + b"\x00" * 20)
        self.assertEqual(pv.image_size(self.t / "b.gif"), (320, 200))
        (self.t / "c.bmp").write_bytes(b"BM" + b"\x00" * 16 + struct.pack("<ii", 640, -480) + b"\x00" * 8)
        self.assertEqual(pv.image_size(self.t / "c.bmp"), (640, 480))
        jpg = (b"\xff\xd8" + b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00" + b"\x00" * 9
               + b"\xff\xc0" + struct.pack(">HBHH", 17, 8, 3024, 4032) + b"\x00" * 10)
        (self.t / "d.jpg").write_bytes(jpg)
        self.assertEqual(pv.image_size(self.t / "d.jpg"), (4032, 3024))
        (self.t / "broken.jpg").write_bytes(b"\xff\xd8\xff\xe0\x00\x01")
        self.assertIsNone(pv.image_size(self.t / "broken.jpg"))

    def test_zip_lists_contents_without_extracting(self):
        z = self.t / "pack.zip"
        with zipfile.ZipFile(z, "w") as zf:
            for i in range(9):
                zf.writestr(f"photos/img{i}.jpg", b"x")
        p = pv.describe(z)
        self.assertIn("9 files", p.details[0])
        self.assertIn("photos/img0.jpg", p.details[0])
        self.assertIn("(+3)", p.details[0])
        self.assertEqual(sorted(x.name for x in self.t.iterdir()), ["pack.zip"])  # nothing extracted

    def test_program_gets_a_warning_and_is_not_read(self):
        f = self.t / "setup.exe"
        f.write_bytes(b"MZ" + b"\x00" * 100)
        with mock.patch.object(pv, "shell_thumbnail") as thumb:
            p = pv.describe(f)
        thumb.assert_not_called()
        self.assertIn("only run it if you expected it", p.note)
        self.assertIsNone(p.lines)

    def test_shortcut_like_and_unknown_files_never_reach_the_shell(self):
        # A received .url/.scf can name an icon on another computer; Explorer would
        # contact it just to draw the icon. They and unknown types get no thumbnail.
        for name, body in (("link.url", "[InternetShortcut]\r\nIconFile=\\\\203.0.113.9\\x\\i.ico"),
                           ("x.scf", "[Shell]\r\nIconFile=\\\\203.0.113.9\\x"),
                           ("a.library-ms", "<x/>"), ("mystery.qqq", "\x00\x01")):
            (self.t / name).write_text(body)
            with mock.patch.object(pv, "shell_thumbnail") as thumb:
                pv.describe(self.t / name)
            thumb.assert_not_called()
        self.assertIn("program or script", pv.describe(self.t / "link.url").note)

    def test_zip_with_a_huge_list_is_only_counted(self):
        z = self.t / "many.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("a.txt", b"x")
        with mock.patch.object(pv, "ZIP_MAX_LIST", 0), \
                mock.patch.object(zipfile.ZipFile, "infolist", side_effect=AssertionError):
            self.assertEqual(pv.zip_summary(z), "zip, 1 entries")

    def test_missing_file(self):
        p = pv.describe(self.t / "gone.txt")
        self.assertIn("Cannot read", p.error)
        plain(pv.render(p))  # still renders

    def test_picture_is_drawn_top_down_with_square_pixels(self):
        pic = (4, 4, bytes((255, 0, 0)) * 8 + bytes((0, 0, 255)) * 8)  # red over blue
        t = pv.blocks(pic, 4, 10)
        lines = t.plain.split("\n")
        self.assertEqual(lines, ["▀▀▀▀", "▀▀▀▀"])  # 4x4 pixels = 4 columns x 2 rows
        styles = [str(s.style) for s in t.spans]
        self.assertIn("rgb(255,0,0) on rgb(255,0,0)", styles[0])
        self.assertIn("rgb(0,0,255) on rgb(0,0,255)", styles[-1])

    def test_picture_is_shrunk_to_fit(self):
        pic = (300, 100, bytes(300 * 100 * 3))
        lines = pv.blocks(pic, 60, 20).plain.split("\n")
        self.assertEqual(max(len(x) for x in lines), 60)
        self.assertEqual(len(lines), 10)  # 60 x 20 pixels -> 10 rows

    @unittest.skipUnless(sys.platform == "win32", "Windows shell thumbnails")
    def test_real_thumbnail_of_a_png(self):
        f = png(self.t / "photo.png", 64, 64)
        p = pv.describe(f)
        if p.picture is None:
            self.skipTest("this Windows has no thumbnail provider for PNG")
        w, h, rgb = p.picture
        self.assertEqual(len(rgb), w * h * 3)
        # top is red, bottom is blue
        self.assertGreater(rgb[0], 200)
        self.assertGreater(rgb[-1], 200)


class CliTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.t = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()

    def test_print_received_lists_files_and_where_they_are(self):
        dest = self.t / "sdt-drop"
        (dest / "trip").mkdir(parents=True)
        files = [png(dest / "trip" / "a.png", 30, 20), dest / "notes.txt", dest / "run.exe"]
        files[1].write_text("hi")
        files[2].write_bytes(b"MZ")
        out = io.StringIO()
        pv.print_received(files, dest, stream=out)
        text = out.getvalue()
        self.assertIn("Received 3 files", text)
        self.assertIn(str(dest), text)
        self.assertIn("trip/a.png", text)
        self.assertIn("30 × 20 pixels", text)
        self.assertIn("only run it if you expected it", text)
        self.assertIn("sdt preview", text)
        self.assertNotIn("▀", text)  # not a terminal: no pictures

    def test_sdt_preview_command(self):
        from safedatatransfer import cli
        (self.t / "a.txt").write_text("first line\nsecond")
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(cli.main(["preview", str(self.t / "a.txt"), str(self.t)]), 0)
            self.assertEqual(cli.main(["preview", str(self.t / "nope.txt")]), 1)
        text = out.getvalue()
        self.assertIn("first line", text)
        self.assertIn("Location", text)
        self.assertIn("(1 file)", text)
        self.assertIn("Not found", text)


class OnFileHookTests(unittest.TestCase):
    def test_each_file_is_reported_as_soon_as_it_is_saved(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            src = t / "src"
            src.mkdir()
            for n in ("a.txt", "b.txt", "c.txt"):
                (src / n).write_text(n)
            dest = t / "in"
            seen = []
            server = socket.create_server(("127.0.0.1", 0))
            port = server.getsockname()[1]
            out = {}

            def on_file(path):
                seen.append((path.name, path.exists()))  # complete and in place already

            def receiver():
                conn, _ = server.accept()
                server.close()
                out["got"] = drop._receive_on(conn, CODE, dest, drop.Hooks(
                    log=lambda m: None, ask_accept=lambda o: True, on_file=on_file))

            th = threading.Thread(target=receiver)
            th.start()
            drop.send([src], None, "wifi-direct", f"127.0.0.1:{port}", CODE,
                      drop.Hooks(log=lambda m: None))
            th.join(20)
        self.assertEqual(seen, [("a.txt", True), ("b.txt", True), ("c.txt", True)])
        self.assertEqual([p.name for p in out["got"]], ["a.txt", "b.txt", "c.txt"])


try:
    from textual.widgets import DataTable, Static

    from safedatatransfer.tui.app import SdtApp
    from safedatatransfer.tui.modals import AcceptModal, PreviewModal
    HAVE_TEXTUAL = True
except ImportError:
    HAVE_TEXTUAL = False


@unittest.skipUnless(HAVE_TEXTUAL, "textual not installed")
class DropTabPreviewTests(unittest.TestCase):
    def test_received_files_are_listed_live_and_previewed(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            dest = t / "inbox"
            dest.mkdir()
            dest = dest.resolve()  # full folder name, as the app uses (RUNNER~1 on CI)
            (dest / "notes.txt").write_text("hello from the other PC\nline 2")
            png(dest / "pic.png", 40, 40)
            release = threading.Event()
            seen = {}

            def fake_receive(d, via, allow_cloud, name, hooks):
                hooks.on_ready("sdt-4821", "482-913", d)
                hooks.ask_accept({"sender": "LAPTOP", "files": []})
                hooks.on_file(d / "notes.txt")
                release.wait(10)  # the UI must list the first file while the rest arrives
                hooks.on_file(d / "pic.png")
                return [d / "notes.txt", d / "pic.png"]

            async def wait_for(pilot, cond, timeout=8.0):
                end = time.monotonic() + timeout
                while time.monotonic() < end:
                    if cond():
                        return
                    await pilot.pause(0.1)
                raise AssertionError("condition not reached")

            async def go():
                app = SdtApp(vault_root=t / "vaults", drive_source=lambda: [])
                async with app.run_test(size=(150, 46)) as pilot:
                    await pilot.pause(0.3)
                    await pilot.press("4", "g")
                    await pilot.pause(0.3)
                    await pilot.press("enter")
                    await wait_for(pilot, lambda: isinstance(app.screen, AcceptModal))
                    await pilot.click("#ok")
                    table = app.query_one("#recv-list", DataTable)
                    body = app.query_one("#recv-preview-body", Static)
                    await wait_for(pilot, lambda: table.row_count == 1)
                    await wait_for(pilot, lambda: "hello from the other PC" in plain(body.content))
                    seen["live"] = app.drop_running  # still receiving while it is shown
                    release.set()
                    await wait_for(pilot, lambda: "received 2" in
                                   str(app.query_one("#drop-status", Static).render()))
                    await pilot.pause(0.3)
                    seen["focused"] = app.focused.id
                    await pilot.press("down")
                    await wait_for(pilot, lambda: "pic.png" in plain(body.content))
                    seen["info"] = str(app.query_one("#recv-info", Static).render())
                    await pilot.press("v")
                    await wait_for(pilot, lambda: isinstance(app.screen, PreviewModal))
                    await pilot.press("escape")
                    await pilot.pause(0.2)
                    seen["closed"] = not isinstance(app.screen, PreviewModal)
                    with mock.patch("safedatatransfer.tui.app.subprocess.Popen") as popen:
                        await pilot.press("t")
                        await pilot.pause(0.2)
                    seen["explorer"] = popen.call_args[0][0]

            with mock.patch.object(drop, "DEFAULT_DEST", dest), \
                    mock.patch.object(drop, "receive", fake_receive):
                asyncio.run(go())
        self.assertEqual(seen["live"], "receiving")
        self.assertEqual(seen["focused"], "recv-list")
        self.assertIn("Received 2 file(s)", seen["info"])
        self.assertTrue(seen["closed"])
        self.assertEqual(seen["explorer"], f'explorer /select,"{dest / "pic.png"}"')


if __name__ == "__main__":
    unittest.main()
