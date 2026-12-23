# © 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT License
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ante_terminal as at


def masked_frame(payload: bytes, opcode: int = 0x1) -> bytes:
    mask = b"\x01\x02\x03\x04"
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header += n.to_bytes(2, "big")
    else:
        header.append(0x80 | 127)
        header += n.to_bytes(8, "big")
    return bytes(header) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


class AuthTests(unittest.TestCase):
    def test_fail_closed_no_token(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ)
            env.pop("ANTE_TERMINAL_TOKEN", None)
            env["ANTE_TERMINAL_TOKEN_FILE"] = str(Path(d) / "missing")
            old = dict(os.environ)
            os.environ.clear(); os.environ.update(env)
            try:
                with self.assertRaises(SystemExit):
                    at.load_token()
            finally:
                os.environ.clear(); os.environ.update(old)

    def test_short_token_rejected(self):
        old = os.environ.get("ANTE_TERMINAL_TOKEN")
        os.environ["ANTE_TERMINAL_TOKEN"] = "short"
        try:
            with self.assertRaises(SystemExit):
                at.load_token()
        finally:
            if old is None: os.environ.pop("ANTE_TERMINAL_TOKEN", None)
            else: os.environ["ANTE_TERMINAL_TOKEN"] = old

    def test_loose_token_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "token"
            f.write_text("x" * 32)
            f.chmod(0o644)
            old_t = os.environ.pop("ANTE_TERMINAL_TOKEN", None)
            old_f = os.environ.get("ANTE_TERMINAL_TOKEN_FILE")
            os.environ["ANTE_TERMINAL_TOKEN_FILE"] = str(f)
            try:
                with self.assertRaises(SystemExit):
                    at.load_token()
                f.chmod(0o600)
                self.assertEqual(at.load_token(), "x" * 32)
            finally:
                if old_t: os.environ["ANTE_TERMINAL_TOKEN"] = old_t
                if old_f: os.environ["ANTE_TERMINAL_TOKEN_FILE"] = old_f
                else: os.environ.pop("ANTE_TERMINAL_TOKEN_FILE", None)

    def test_check_token(self):
        self.assertTrue(at.check_token("a" * 20, "a" * 20))
        self.assertFalse(at.check_token("a" * 19 + "b", "a" * 20))
        self.assertFalse(at.check_token("", "a" * 20))
        self.assertFalse(at.check_token(None, "a" * 20))


class FrameTests(unittest.TestCase):
    def test_masked_roundtrip(self):
        r = at.FrameReader()
        msgs = list(r.feed(masked_frame(b"hello")))
        self.assertEqual(msgs, [(0x1, b"hello")])

    def test_split_feed_and_large(self):
        payload = b"y" * 5000
        frame = masked_frame(payload, 0x2)
        r = at.FrameReader()
        msgs = []
        for i in range(0, len(frame), 777):
            msgs += list(r.feed(frame[i:i + 777]))
        self.assertEqual(msgs, [(0x2, payload)])

    def test_encode_lengths(self):
        self.assertEqual(at.encode_frame(b"hi")[1], 2)
        self.assertEqual(at.encode_frame(b"z" * 200)[1], 126)
        self.assertEqual(at.encode_frame(b"z" * 70000)[1], 127)


class PtyTests(unittest.TestCase):
    def test_pty_echo_roundtrip(self):
        s = at.PtySession("/bin/sh")
        try:
            s.resize(80, 24)
            s.write(b"echo ante-terminal-ok\n")
            out = b""
            deadline = time.time() + 5
            while time.time() < deadline and b"ante-terminal-ok" not in out:
                out += s.read_available(0.5)
            self.assertIn(b"ante-terminal-ok", out)
        finally:
            s.close()


class ServerTests(unittest.TestCase):
    def test_default_bind_is_loopback(self):
        self.assertEqual(at.DEFAULT_HOST, "127.0.0.1")
        self.assertEqual(at.DEFAULT_PORT, 7681)

    def test_ws_auth_gate_and_echo(self):
        srv = at.Server("127.0.0.1", 0, "t" * 24)
        port = srv.sock.getsockname()[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def connect(token):
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            c.sendall(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\n\r\n"
            )
            resp = b""
            while b"\r\n\r\n" not in resp:
                resp += c.recv(4096)
            self.assertIn(b"101", resp.split(b"\r\n")[0])
            c.sendall(masked_frame(json.dumps({"type": "auth", "token": token}).encode()))
            return c

        bad = connect("wrong-token-wrong-token")
        data = bad.recv(4096)
        self.assertIn(b'"ok": false', data)
        bad.close()

        good = connect("t" * 24)
        data = b""
        good.settimeout(5)
        while b'"ok": true' not in data:
            data += good.recv(4096)
        good.sendall(masked_frame(b"echo ws-roundtrip-ok\n", 0x2))
        out = b""
        deadline = time.time() + 5
        while time.time() < deadline and b"ws-roundtrip-ok" not in out:
            try:
                chunk = good.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
        self.assertIn(b"ws-roundtrip-ok", out)
        good.close()
        srv.sock.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
