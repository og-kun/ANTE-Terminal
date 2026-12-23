# © 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT License
"""Native .hum tests: envelopes, registers, approvals, ledger, bases."""
import hashlib
import hmac
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ante_terminal as at

SECRET = "test-hum-secret-0123456789abcdef"


class BaseLayerTests(unittest.TestCase):
    def test_roundtrips_tested_bases(self):
        for base in (2, 8, 9, 10, 16):
            for value in (0, 1, 8, 9, 10, 255, 7681, 1_000_000, -42):
                field = at.encode_number(value, base)
                self.assertEqual(field["base"], base)
                self.assertEqual(at.decode_number(field), value)

    def test_value_invariant_across_bases(self):
        # Same value, different shadows: 7681 in every tested base.
        views = {b: at.encode_number(7681, b)["digits"]
                 for b in (2, 8, 9, 10, 16)}
        self.assertEqual(views[10], "7681")
        self.assertEqual(views[16], "1e01")
        self.assertEqual(len(set(views.values())), 5)
        for base, digits in views.items():
            self.assertEqual(
                at.decode_number({"base": base, "digits": digits}), 7681)

    def test_plain_int_and_bad_base(self):
        self.assertEqual(at.decode_number(7), 7)
        with self.assertRaises(ValueError):
            at.encode_number(7, 1)
        with self.assertRaises(ValueError):
            at.decode_number({"base": 99, "digits": "10"})


class HumNodeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.srv = at.Server("127.0.0.1", 0, "t" * 24,
                             ledger_path=str(d / "ledger.jsonl"),
                             approvals_path=str(d / "approvals.json"),
                             hum_secret=SECRET)
        self.node = self.srv.hum

    def tearDown(self):
        self.srv.sock.close()
        self.tmp.cleanup()

    def env(self, tool, register, args=None, **kw):
        return at.make_envelope("test-peer", tool, register, args or {},
                                SECRET, **kw)

    def test_status_kun_ok_and_base_view(self):
        reply = self.node.receive(
            self.env("terminal.status", ".kun", base=9), peer="127.0.0.1")
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["result"]["version"], "0.2.0")
        # Numbers come back expressed in the envelope's base (9).
        self.assertEqual(reply["result"]["sessions"],
                         {"base": 9, "digits": "0"})
        self.assertTrue(self.node.ledger.verify())

    def test_bad_hmac_refused(self):
        env = self.env("terminal.status", ".kun")
        env["args"] = {"tampered": True}  # signature no longer matches
        reply = self.node.receive(env)
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "bad_signature")

    def test_replay_nonce_refused(self):
        env = self.env("terminal.status", ".kun")
        self.assertTrue(self.node.receive(env)["ok"])
        reply = self.node.receive(env)
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "replay")

    def test_stale_timestamp_refused(self):
        env = self.env("terminal.status", ".kun")
        env["ts"] = time.time() - 10_000
        body = {k: v for k, v in env.items() if k != "sig"}
        env["sig"] = hmac.new(SECRET.encode(), at.canonical(body),
                              hashlib.sha256).hexdigest()
        reply = self.node.receive(env)
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "stale")

    def test_unregistered_tool_refused_and_audited(self):
        before = len(self.node.ledger.entries)
        reply = self.node.receive(self.env("terminal.rm_rf", ".san"))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "unknown_tool")
        self.assertEqual(len(self.node.ledger.entries), before + 1)
        self.assertEqual(self.node.ledger.entries[-1]["outcome"],
                         "denied:unknown_tool")

    def test_register_mismatch_refused(self):
        # A write dressed as a read never runs.
        reply = self.node.receive(
            self.env("terminal.exec", ".kun", {"command": "echo hi"}))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "register_mismatch")

    def test_san_without_approval_refused_in_words(self):
        reply = self.node.receive(
            self.env("terminal.exec", ".san", {"command": "echo hi"}))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "not_approved")
        self.assertIn("Nothing ran", reply["error"]["message"])

    def test_san_with_bound_approval_executes_once(self):
        args = {"command": "echo hum-native-ok"}
        approval = self.node.approvals.mint("terminal.exec", args)
        reply = self.node.receive(
            self.env("terminal.exec", ".san", args, approval=approval))
        self.assertTrue(reply["ok"])
        self.assertIn("hum-native-ok", reply["result"]["output"])
        self.assertEqual(
            at.decode_number(reply["result"]["returncode"]), 0)
        # Single-use: the same approval never works twice.
        reply2 = self.node.receive(
            self.env("terminal.exec", ".san", args, approval=approval))
        self.assertFalse(reply2["ok"])
        self.assertEqual(reply2["error"]["code"], "not_approved")

    def test_approval_bound_to_exact_args(self):
        approval = self.node.approvals.mint(
            "terminal.exec", {"command": "echo approved"})
        reply = self.node.receive(self.env(
            "terminal.exec", ".san", {"command": "echo different"},
            approval=approval))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "not_approved")

    def test_exec_timeout_base_tagged_number(self):
        # timeout_s arrives as base-9 digits "11" == 10 seconds.
        args = {"command": "echo base-ok",
                "timeout_s": {"base": 9, "digits": "11"}}
        approval = self.node.approvals.mint("terminal.exec", args)
        reply = self.node.receive(
            self.env("terminal.exec", ".san", args, approval=approval))
        self.assertTrue(reply["ok"])
        self.assertIn("base-ok", reply["result"]["output"])

    def test_session_open_grant_single_use(self):
        approval = self.node.approvals.mint("terminal.session.open", {})
        reply = self.node.receive(self.env(
            "terminal.session.open", ".san", {}, approval=approval))
        self.assertTrue(reply["ok"])
        grant = reply["result"]["session_grant"]
        self.assertTrue(self.node.consume_grant(grant))
        self.assertFalse(self.node.consume_grant(grant))

    def test_ledger_chain_and_tamper_detection(self):
        self.node.receive(self.env("terminal.status", ".kun"))
        self.node.receive(self.env("nope.tool", ".kun"))
        count, valid = at.verify_ledger_file(self.node.ledger.path)
        self.assertEqual(count, 2)
        self.assertTrue(valid)
        lines = Path(self.node.ledger.path).read_text().splitlines()
        entry = json.loads(lines[0])
        entry["outcome"] = "ok"  # rewrite history
        entry["tool"] = "terminal.exec"
        lines[0] = json.dumps(entry, sort_keys=True)
        Path(self.node.ledger.path).write_text("\n".join(lines) + "\n")
        _, valid_after = at.verify_ledger_file(self.node.ledger.path)
        self.assertFalse(valid_after)


class HumHttpTests(unittest.TestCase):
    def test_post_hum_live(self):
        with tempfile.TemporaryDirectory() as d:
            srv = at.Server("127.0.0.1", 0, "t" * 24,
                            ledger_path=str(Path(d) / "ledger.jsonl"),
                            approvals_path=str(Path(d) / "approvals.json"),
                            hum_secret=SECRET)
            port = srv.sock.getsockname()[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                env = at.make_envelope("test-peer", "terminal.status",
                                       ".kun", {}, SECRET, base=16)
                body = json.dumps(env).encode()
                conn = socket.create_connection(("127.0.0.1", port),
                                                timeout=5)
                conn.sendall(
                    b"POST /hum HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body)
                resp = b""
                while b"\r\n\r\n" not in resp or len(resp) < 200:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    resp += chunk
                    if b'"ok": true' in resp:
                        break
                conn.close()
                self.assertIn(b"200 OK", resp.split(b"\r\n")[0])
                payload = json.loads(resp.split(b"\r\n\r\n", 1)[1])
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["base"], 16)
            finally:
                srv.sock.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
