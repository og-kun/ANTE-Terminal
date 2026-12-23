# © 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT License
"""Owner-exclusive sessions (v0.3.0): generations, cascade, expiry,
rotation, owner controls, .hum session tools, audit events."""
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

TOKEN = "owner-test-token-0123456789"
SECRET = "test-hum-secret-0123456789abcdef"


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
    return bytes(header) + mask + bytes(
        b ^ mask[i % 4] for i, b in enumerate(payload))


class WsClient:
    """Minimal WS client: auth, owner controls, read JSON text frames."""

    def __init__(self, port, token):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.sock.sendall(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n\r\n")
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += self.sock.recv(4096)
        assert b"101" in resp.split(b"\r\n")[0]
        self.buf = resp.split(b"\r\n\r\n", 1)[1]
        self.send_json({"type": "auth", "token": token})
        self.auth = self.read_json()

    def send_json(self, obj):
        self.sock.sendall(masked_frame(json.dumps(obj).encode()))

    def send_input(self, text):
        self.sock.sendall(masked_frame(text.encode(), 0x2))

    def _read_frame(self, timeout=5):
        self.sock.settimeout(timeout)
        while True:
            if len(self.buf) >= 2:
                length = self.buf[1] & 0x7F
                pos = 2
                if length == 126:
                    if len(self.buf) >= 4:
                        length = int.from_bytes(self.buf[2:4], "big")
                        pos = 4
                elif length == 127:
                    if len(self.buf) >= 10:
                        length = int.from_bytes(self.buf[2:10], "big")
                        pos = 10
                if len(self.buf) >= pos + length and pos > 2 or (
                        length < 126 and len(self.buf) >= 2 + length):
                    opcode = self.buf[0] & 0x0F
                    payload = self.buf[pos:pos + length]
                    self.buf = self.buf[pos + length:]
                    return opcode, payload
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk

    def read_json(self, timeout=5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            opcode, payload = self._read_frame(
                max(0.1, deadline - time.time()))
            if opcode == 0x1:
                return json.loads(payload.decode())
        raise TimeoutError("no JSON frame")

    def owner(self, action, **kw):
        self.send_json({"type": "owner", "action": action, **kw})
        return self.read_json()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def wait_for(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class OwnerSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.audit_path = d / "audit.log"
        self._old_audit = os.environ.get("ANTE_TERMINAL_AUDIT_LOG")
        os.environ["ANTE_TERMINAL_AUDIT_LOG"] = str(self.audit_path)
        self.token_file = d / "token"
        at.write_token_file(self.token_file, TOKEN)
        self.srv = self.make_server()
        self.clients = []

    def make_server(self, **kw):
        srv = at.Server(
            "127.0.0.1", 0, TOKEN,
            ledger_path=str(Path(self.tmp.name) / "ledger.jsonl"),
            approvals_path=str(Path(self.tmp.name) / "approvals.json"),
            hum_secret=SECRET,
            token_file=str(self.token_file),
            reaper_interval=0.05, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    def tearDown(self):
        for c in self.clients:
            c.close()
        self.srv.revoke_all(by="test", include_owner=True)
        self.srv.close()
        # Owner close auto-rotates the token (async disconnect threads
        # included); let that settle before removing the tmp dir.
        wait_for(lambda: self.srv.active_sessions == 0)
        time.sleep(0.2)
        if self._old_audit is None:
            os.environ.pop("ANTE_TERMINAL_AUDIT_LOG", None)
        else:
            os.environ["ANTE_TERMINAL_AUDIT_LOG"] = self._old_audit
        self.tmp.cleanup()

    def connect(self, token=TOKEN, srv=None):
        c = WsClient((srv or self.srv).port, token)
        self.clients.append(c)
        return c

    def audit_text(self):
        return (self.audit_path.read_text()
                if self.audit_path.exists() else "")

    # -- generations / exclusivity --------------------------------------
    def test_first_is_owner_gen1_second_is_subordinate_gen2(self):
        owner = self.connect()
        self.assertTrue(owner.auth["ok"])
        self.assertEqual(owner.auth["role"], "owner")
        self.assertEqual(owner.auth["generation"], 1)
        sub = self.connect()
        self.assertTrue(sub.auth["ok"])
        self.assertEqual(sub.auth["role"], "subordinate")
        self.assertEqual(sub.auth["generation"], 2)
        sessions = owner.owner("list")["sessions"]
        self.assertEqual([s["generation"] for s in sessions], [1, 2])
        self.assertEqual(sessions[0]["role"], "owner")

    def test_refuse_policy_second_session_refused_and_audited(self):
        srv = self.make_server(subordinate_policy="refuse")
        try:
            owner = self.connect(srv=srv)
            self.assertEqual(owner.auth["role"], "owner")
            second = self.connect(srv=srv)
            self.assertFalse(second.auth["ok"])
            self.assertEqual(second.auth["error"], "owner_session_active")
            self.assertEqual(srv.active_sessions, 1)
            self.assertIn("second-session refusal", self.audit_text())
            # Correct-token refusal never counts toward lockout.
            self.assertFalse(srv.locked_out("127.0.0.1"))
        finally:
            srv.revoke_all(by="test", include_owner=True)
            srv.close()

    def test_subordinate_cannot_use_owner_controls(self):
        owner = self.connect()
        sub = self.connect()
        for action in ("list", "kick", "revoke_all", "rotate"):
            reply = sub.owner(action, session_id=owner.auth["session_id"])
            self.assertFalse(reply["ok"], action)
            self.assertEqual(reply["error"], "owner_only")
        self.assertIn("owner control denied", self.audit_text())
        # Owner untouched, token untouched.
        self.assertEqual(self.srv.active_sessions, 2)
        self.assertTrue(at.check_token(TOKEN, self.srv.token))

    def test_owner_kick_subordinate(self):
        owner = self.connect()
        sub = self.connect()
        reply = owner.owner("kick", session_id=sub.auth["session_id"])
        self.assertTrue(reply["ok"])
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 1))
        self.assertIn("kick gen=2", self.audit_text())
        # Owner still fully functional.
        self.assertTrue(owner.owner("list")["ok"])

    def test_owner_close_cascades_to_subordinates(self):
        owner = self.connect()
        sub1 = self.connect()
        sub2 = self.connect()
        self.assertEqual(self.srv.active_sessions, 3)
        owner.close()
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 0))
        self.assertIsNone(self.srv.owner_id)
        self.assertIn("cascade close gen=2", self.audit_text())
        self.assertIn("cascade close gen=3", self.audit_text())
        sub1.close(); sub2.close()

    def test_subordinate_close_does_not_affect_owner(self):
        owner = self.connect()
        sub = self.connect()
        sub.close()
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 1))
        self.assertEqual(self.srv.owner_id, owner.auth["session_id"])
        self.assertTrue(owner.owner("list")["ok"])

    def test_grant_session_never_owner_and_cascades(self):
        approval = self.srv.hum.approvals.mint("terminal.session.open", {})
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.session.open", ".san", {}, SECRET,
            approval=approval))
        grant = reply["result"]["session_grant"]
        grant_client = self.connect(token=grant)
        self.assertEqual(grant_client.auth["role"], "subordinate")
        self.assertIsNone(self.srv.owner_id)
        owner = self.connect()
        self.assertEqual(owner.auth["role"], "owner")
        owner.close()
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 0))

    def test_subordinate_cannot_outlive_owner_cap(self):
        srv = self.make_server(session_max_s=100)
        try:
            owner_rec, _ = srv.claim_session("127.0.0.1", "token")
            owner_rec.expires_at = time.time() + 5  # owner near expiry
            sub_rec, _ = srv.claim_session("127.0.0.1", "token")
            self.assertLessEqual(sub_rec.expires_at, owner_rec.expires_at)
            srv.close_session(owner_rec, "test")
            self.assertEqual(srv.active_sessions, 0)  # cascade
        finally:
            srv.close()

    # -- expiry -----------------------------------------------------------
    def test_hard_expiry_kills_session_and_cascades(self):
        srv = self.make_server(session_max_s=1, session_idle_s=100)
        try:
            owner = self.connect(srv=srv)
            sub = self.connect(srv=srv)
            self.assertEqual(srv.active_sessions, 2)
            self.assertTrue(wait_for(lambda: srv.active_sessions == 0,
                                     timeout=4))
            self.assertIn("reason=hard_lifetime", self.audit_text())
            owner.close(); sub.close()
        finally:
            srv.close()

    def test_idle_expiry(self):
        srv = self.make_server(session_max_s=100, session_idle_s=1)
        try:
            owner = self.connect(srv=srv)
            self.assertTrue(wait_for(lambda: srv.active_sessions == 0,
                                     timeout=4))
            self.assertIn("reason=idle", self.audit_text())
            owner.close()
        finally:
            srv.close()

    def test_activity_resets_idle(self):
        srv = self.make_server(session_max_s=100, session_idle_s=2)
        try:
            owner = self.connect(srv=srv)
            time.sleep(1.2)
            owner.send_input("echo still-here\n")
            time.sleep(1.2)  # 2.4s total, but idle only ~1.2s
            self.assertEqual(srv.active_sessions, 1)
            owner.close()
        finally:
            srv.revoke_all(by="test", include_owner=True)
            srv.close()

    # -- rotation ---------------------------------------------------------
    def test_owner_rotation_invalidates_old_kicks_subordinates(self):
        owner = self.connect()
        sub = self.connect()
        reply = owner.owner("rotate")
        self.assertTrue(reply["ok"])
        fresh = reply["new_token"]
        self.assertNotEqual(fresh, TOKEN)
        # Subordinate gone, owner survives.
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 1))
        # Old token dead, new token works (as subordinate: seat taken).
        old_try = self.connect(token=TOKEN)
        self.assertFalse(old_try.auth["ok"])
        new_try = self.connect(token=fresh)
        self.assertTrue(new_try.auth["ok"])
        self.assertEqual(new_try.auth["role"], "subordinate")
        # Token file updated atomically, mode 0600.
        self.assertEqual(self.token_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(at.read_token_file(self.token_file), fresh)
        self.assertIn("token rotation source=owner-session",
                      self.audit_text())
        sub.close()

    def test_hum_rotation_closes_everything_token_not_returned(self):
        owner = self.connect()
        sub = self.connect()
        approval = self.srv.hum.approvals.mint("terminal.token.rotate", {})
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.token.rotate", ".san", {}, SECRET,
            approval=approval))
        self.assertTrue(reply["ok"])
        self.assertNotIn("new_token", json.dumps(reply))
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 0))
        fresh = at.read_token_file(self.token_file)
        self.assertNotEqual(fresh, TOKEN)
        self.assertFalse(self.connect(token=TOKEN).auth["ok"])
        again = self.connect(token=fresh)
        self.assertEqual(again.auth["role"], "owner")  # seat free again
        owner.close(); sub.close()

    def test_cli_rotate_token_and_server_reload(self):
        owner = self.connect()
        sub = self.connect()
        env = dict(os.environ)
        env["ANTE_TERMINAL_TOKEN_FILE"] = str(self.token_file)
        old = dict(os.environ)
        os.environ.clear(); os.environ.update(env)
        try:
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = at.main(["rotate-token"])
            self.assertEqual(rc, 0)
            fresh = buf.getvalue().strip()
        finally:
            os.environ.clear(); os.environ.update(old)
        self.assertEqual(at.read_token_file(self.token_file), fresh)
        self.assertEqual(self.token_file.stat().st_mode & 0o777, 0o600)
        # Next auth picks the rotation up: old token fails...
        self.assertFalse(self.connect(token=TOKEN).auth["ok"])
        # ...subordinate was closed by the reload, owner survived...
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 1))
        # ...and the fresh token authenticates.
        self.assertTrue(self.connect(token=fresh).auth["ok"])
        self.assertIn("source=cli-file", self.audit_text())
        owner.close(); sub.close()

    # -- .hum session tools ----------------------------------------------
    def test_hum_session_list_kun(self):
        self.connect()
        self.connect()
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.session.list", ".kun", {}, SECRET, base=10))
        self.assertTrue(reply["ok"])
        sessions = reply["result"]["sessions"]
        self.assertEqual([s["generation"] for s in sessions], [1, 2])
        self.assertTrue(reply["result"]["owner_present"])

    def test_hum_revoke_all_register_and_approval_enforced(self):
        self.connect()
        self.connect()
        node = self.srv.hum
        # Dressed as a read: refused.
        reply = node.receive(at.make_envelope(
            "test", "terminal.session.revoke_all", ".kun", {}, SECRET))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "register_mismatch")
        # .san without approval: refused, nothing closed.
        reply = node.receive(at.make_envelope(
            "test", "terminal.session.revoke_all", ".san", {}, SECRET))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "not_approved")
        self.assertEqual(self.srv.active_sessions, 2)
        # With bound approval: every session closes, owner included.
        approval = node.approvals.mint("terminal.session.revoke_all", {})
        reply = node.receive(at.make_envelope(
            "test", "terminal.session.revoke_all", ".san", {}, SECRET,
            approval=approval))
        self.assertTrue(reply["ok"])
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 0))

    def test_hum_rotate_register_enforced(self):
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.token.rotate", ".kun", {}, SECRET))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "register_mismatch")
        self.assertTrue(at.check_token(TOKEN, self.srv.token))

    # -- audit -------------------------------------------------------------
    def test_audit_events_and_token_never_logged(self):
        owner = self.connect()
        sub = self.connect()
        owner.owner("kick", session_id=sub.auth["session_id"])
        reply = owner.owner("rotate")
        fresh = reply["new_token"]
        owner.close()
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 0))
        text = self.audit_text()
        for event in ("owner claim gen=1", "subordinate session gen=2",
                      "kick gen=2", "token rotation"):
            self.assertIn(event, text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(fresh, text)
        sub.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
