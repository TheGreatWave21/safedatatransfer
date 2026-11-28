"""What each side is told when the other one stops, the link drops, or the code is wrong.
Everything runs over 127.0.0.1 only."""

import io
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from safedatatransfer.local_drop import commands as drop
from safedatatransfer.local_drop import protocol as p

CODE = "482-913"


class WrongCodeTests(unittest.TestCase):
    def test_sender_is_told_the_code_was_wrong(self):
        # Before: the receiver closes without answering a wrong code, so the sender only
        # ever saw "Connection closed by peer." and never the wrong-code message.
        server = socket.create_server(("127.0.0.1", 0))
        port = server.getsockname()[1]
        out = {}

        def receiver():
            conn, _ = server.accept()
            server.close()
            with conn:
                try:
                    p.handshake_receiver(conn, CODE)
                except p.ProtocolError as e:
                    out["receiver"] = e

        th = threading.Thread(target=receiver)
        th.start()
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.settimeout(10)
            with self.assertRaises(p.WrongCode) as cm:
                p.handshake_sender(s, "111-111")
        th.join(10)
        self.assertIsInstance(out["receiver"], p.WrongCode)
        self.assertIn("Wrong code", str(cm.exception))
        self.assertIn("start it again", str(cm.exception))


class StopTests(unittest.TestCase):
    """Stop on one PC: the other gets a clear message (not "[WinError 10054] ..."),
    nobody hangs, and no partial file is left."""

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.t = Path(self._t.name)
        self.big = self.t / "video.mov"
        self.big.write_bytes(os.urandom(12 << 20))
        self.dest = self.t / "in"

    def tearDown(self):
        self._t.cleanup()

    def _run(self, stopper: str) -> dict:
        server = socket.create_server(("127.0.0.1", 0))
        port = server.getsockname()[1]
        stop = threading.Event()
        out: dict = {}

        def progress(done, total):
            if done >= 3 << 20:
                stop.set()

        def hooks(side):
            mine = side == stopper
            return drop.Hooks(log=lambda m: None, ask_accept=lambda o: True,
                              progress=progress if mine else None,
                              cancelled=stop.is_set if mine else (lambda: False))

        def receiver():
            conn, _ = server.accept()
            server.close()
            try:
                drop._receive_on(conn, CODE, self.dest, hooks("receiver"))
            except BaseException as e:  # noqa: BLE001 - recorded for the test
                out["receiver"] = e

        th = threading.Thread(target=receiver)
        th.start()
        try:
            drop.send([self.big], None, "wifi-direct", f"127.0.0.1:{port}", CODE, hooks("sender"))
        except BaseException as e:  # noqa: BLE001
            out["sender"] = e
        th.join(30)
        self.assertFalse(th.is_alive(), "the receiver must not hang")
        left = [f for f in self.dest.rglob("*") if f.is_file()] if self.dest.exists() else []
        self.assertEqual(left, [], "no partial file may remain")
        return out

    def test_receiver_stops(self):
        out = self._run("receiver")
        self.assertIsInstance(out["receiver"], drop.Cancelled)
        self.assertIsInstance(out["sender"], p.ConnectionLost)
        self.assertNotIn("WinError", str(out["sender"]))
        self.assertIn("stopped the transfer", str(out["sender"]))

    def test_sender_stops(self):
        out = self._run("sender")
        self.assertIsInstance(out["sender"], drop.Cancelled)
        self.assertIsInstance(out["receiver"], p.ConnectionLost)


class SilentLinkTests(unittest.TestCase):
    def test_peer_that_goes_silent_gives_a_clear_timeout(self):
        a, b = socket.socketpair()
        with a, b:
            a.settimeout(1)
            with self.assertRaises(p.ConnectionLost) as cm:
                p.recv_frame(a, 100)  # b never sends anything (out of range, frozen, ...)
        self.assertIn("stopped responding", str(cm.exception))
        self.assertIn("1 s", str(cm.exception))

    def test_closed_connection(self):
        a, b = socket.socketpair()
        with a:
            b.close()
            with self.assertRaises(p.ConnectionLost):
                p.recv_frame(a, 100)


class _Tty(io.StringIO):
    def isatty(self):
        return True


class CliProgressTests(unittest.TestCase):
    def test_progress_line_updates_and_log_lines_do_not_mix_with_it(self):
        out = _Tty()
        bar = drop.CliProgress(out, every=0)
        bar.progress(0, 200 << 20)
        bar.progress(100 << 20, 200 << 20)
        bar.log("  sent a.mov")
        bar.progress(200 << 20, 200 << 20)
        bar.end()
        text = out.getvalue()
        self.assertIn(" 50%", text)
        self.assertIn("100%", text)
        self.assertIn("\n  sent a.mov\n", text)  # the log line starts on a fresh line
        self.assertTrue(text.endswith("\n"))

    def test_updates_are_throttled_but_the_last_one_is_shown(self):
        out = _Tty()
        bar = drop.CliProgress(out, every=60)
        for done in range(0, 101):
            bar.progress(done, 100)
        self.assertEqual(out.getvalue().count(chr(13)), 2)  # the first and the final 100%
        self.assertIn("100%", out.getvalue())

    def test_silent_when_output_is_not_a_terminal(self):
        out = io.StringIO()
        bar = drop.CliProgress(out, every=0)
        bar.progress(50, 100)
        bar.end()
        bar.log("done")
        self.assertEqual(out.getvalue(), "done\n")


if __name__ == "__main__":
    unittest.main()
