# © 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT License
"""Grant-first login + automatic rotation (v0.3.0 unreleased addition):
single-use grants, owner-capable grants, tap-to-approve pending logins,
scheduled rotation, rotation on owner close, secrets never audited."""
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ante_terminal as at

TOKEN = "grant-test-token-0123456789ab"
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
    def __init__(self, port, first_message):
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
        self.send_json(first_message)

    def send_json(self, obj):
        self.sock.sendall(masked_frame(json.dumps(obj).encode()))

    def _read_frame(self, timeout=5):
        self.sock.settimeout(timeout)
        while True:
            if len(self.buf) >= 2:
                length = self.buf[1] & 0x7F
                pos = 2
                if length == 126 and len(self.buf) >= 4:
                    length = int.from_bytes(self.buf[2:4], "big")
                    pos = 4
                elif length == 127 and len(self.buf) >= 10:
                    length = int.from_bytes(self.buf[2:10], "big")
                    pos = 10
                if length < 126 and len(self.buf) >= 2 + length or (
                        pos > 2 and len(self.buf) >= pos + length):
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

    def read_until(self, type_, timeout=5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self.read_json(max(0.1, deadline - time.time()))
            if msg.get("type") == type_:
                return msg
        raise TimeoutError(f"no {type_} frame")

    def owner(self, action, **kw):
        self.send_json({"type": "owner", "action": action, **kw})
        return self.read_until("owner")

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


class GrantFirstTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.audit_path = d / "audit.log"
        self._old_env = dict(os.environ)
        os.environ["ANTE_TERMINAL_AUDIT_LOG"] = str(self.audit_path)
        self.token_file = d / "token"
        at.write_token_file(self.token_file, TOKEN)
        self.srv = self.make_server()
        self.clients = []
        self.extra_servers = []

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
        for srv in [self.srv, *self.extra_servers]:
            srv.revoke_all(by="test", include_owner=True)
            srv.close()
        # Let async disconnect/rotation threads settle before cleanup.
        wait_for(lambda: all(
            s.active_sessions == 0
            for s in [self.srv, *self.extra_servers]))
        time.sleep(0.2)
        os.environ.clear()
        os.environ.update(self._old_env)
        self.tmp.cleanup()

    def connect(self, token=TOKEN, srv=None):
        c = WsClient((srv or self.srv).port,
                     {"type": "auth", "token": token})
        c.auth = c.read_until("auth")
        self.clients.append(c)
        return c

    def request_access(self, srv=None):
        c = WsClient((srv or self.srv).port, {"type": "request_access"})
        c.pending = c.read_until("pending")
        self.clients.append(c)
        return c

    def audit_text(self):
        return (self.audit_path.read_text()
                if self.audit_path.exists() else "")

    def cli(self, argv, srv=None):
        srv = srv or self.srv
        os.environ["ANTE_TERMINAL_TOKEN_FILE"] = str(self.token_file)
        os.environ["ANTE_TERMINAL_APPROVALS"] = str(
            Path(self.tmp.name) / "approvals.json")
        os.environ["ANTE_TERMINAL_PORT"] = str(srv.port)
        os.environ["ANTE_TERMINAL_HUM_SECRET"] = SECRET
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = at.main(argv)
        return rc, buf.getvalue().strip()

    # -- grants -----------------------------------------------------------
    def test_owner_minted_grant_login_subordinate_and_single_use(self):
        owner = self.connect()
        reply = owner.owner("grant")
        self.assertTrue(reply["ok"])
        grant = reply["grant"]
        self.assertFalse(reply["owner_capable"])
        guest = self.connect(token=grant)
        self.assertTrue(guest.auth["ok"])
        self.assertEqual(guest.auth["role"], "subordinate")
        # Reuse refused: single-use means single-use.
        again = self.connect(token=grant)
        self.assertFalse(again.auth["ok"])
        text = self.audit_text()
        self.assertIn("grant mint", text)
        self.assertIn("grant used", text)
        self.assertNotIn(grant, text)

    def test_grant_expiry_refused(self):
        srv = self.make_server(grant_ttl_s=0.3)
        self.extra_servers.append(srv)
        grant = srv.hum.mint_grant(source="test")
        time.sleep(0.5)
        late = self.connect(token=grant, srv=srv)
        self.assertFalse(late.auth["ok"])
        self.assertIn("grant expired", self.audit_text())

    def test_owner_capable_grant_claims_empty_seat_only(self):
        grant = self.srv.hum.mint_grant(owner_capable=True, source="test")
        first = self.connect(token=grant)
        self.assertEqual(first.auth["role"], "owner")
        # Second owner-capable grant while seat taken: subordinate.
        grant2 = self.srv.hum.mint_grant(owner_capable=True, source="test")
        second = self.connect(token=grant2)
        self.assertEqual(second.auth["role"], "subordinate")
        self.assertEqual(self.srv.owner_id, first.auth["session_id"])

    def test_plain_grant_never_claims_seat(self):
        grant = self.srv.hum.mint_grant(source="test")
        guest = self.connect(token=grant)
        self.assertEqual(guest.auth["role"], "subordinate")
        self.assertIsNone(self.srv.owner_id)

    def test_hum_session_open_owner_capable_and_ttl_args(self):
        args = {"owner_capable": True, "ttl_s": {"base": 9, "digits": "66"}}
        approval = self.srv.hum.approvals.mint(
            "terminal.session.open", args)
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.session.open", ".san", args, SECRET,
            approval=approval))
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["result"]["owner_capable"])
        self.assertEqual(
            at.decode_number(reply["result"]["expires_in_s"]), 60)
        first = self.connect(token=reply["result"]["session_grant"])
        self.assertEqual(first.auth["role"], "owner")

    def test_cli_grant_mints_usable_grant(self):
        rc, grant = self.cli(["grant"])
        self.assertEqual(rc, 0)
        guest = self.connect(token=grant)
        self.assertTrue(guest.auth["ok"])
        self.assertEqual(guest.auth["role"], "subordinate")
        self.assertNotIn(grant, self.audit_text())

    def test_subordinate_cannot_mint_grant_or_decide_login(self):
        owner = self.connect()
        sub = self.connect()
        for action in ("grant", "pending", "approve_login", "deny_login"):
            reply = sub.owner(action, request_id="whatever")
            self.assertFalse(reply["ok"], action)
            self.assertEqual(reply["error"], "owner_only")
        self.assertIn("owner control denied", self.audit_text())

    def test_rotation_clears_outstanding_grants(self):
        owner = self.connect()
        grant = owner.owner("grant")["grant"]
        owner.owner("rotate")
        refused = self.connect(token=grant)
        self.assertFalse(refused.auth["ok"])

    # -- tap-to-approve -----------------------------------------------------
    def test_pending_login_approved_by_owner_no_token(self):
        owner = self.connect()
        guest = self.request_access()
        rid = guest.pending["request_id"]
        # Owner is prompted in the live session and can list pending.
        prompt = owner.read_until("pending_login")
        self.assertEqual(prompt["request_id"], rid)
        listed = owner.owner("pending")["pending"]
        self.assertEqual([p["request_id"] for p in listed], [rid])
        reply = owner.owner("approve_login", request_id=rid)
        self.assertTrue(reply["ok"])
        guest.auth = guest.read_until("auth")
        self.assertTrue(guest.auth["ok"])
        self.assertEqual(guest.auth["role"], "subordinate")
        text = self.audit_text()
        self.assertIn(f"login request pending id={rid}", text)
        self.assertIn(f"login request approved id={rid}", text)

    def test_pending_login_denied_refused_and_audited(self):
        owner = self.connect()
        guest = self.request_access()
        rid = guest.pending["request_id"]
        owner.read_until("pending_login")
        reply = owner.owner("deny_login", request_id=rid)
        self.assertTrue(reply["ok"])
        guest.auth = guest.read_until("auth")
        self.assertFalse(guest.auth["ok"])
        self.assertEqual(guest.auth["error"], "login_denied")
        self.assertIn(f"login request denied id={rid}", self.audit_text())
        self.assertEqual(self.srv.active_sessions, 1)  # owner only

    def test_pending_login_timeout_fail_closed(self):
        srv = self.make_server(pending_ttl_s=0.5)
        self.extra_servers.append(srv)
        guest = self.request_access(srv=srv)
        guest.auth = guest.read_until("auth", timeout=5)
        self.assertFalse(guest.auth["ok"])
        self.assertEqual(guest.auth["error"], "login_timeout")
        self.assertIn("login request timeout", self.audit_text())
        self.assertEqual(srv.active_sessions, 0)

    def test_cli_pending_and_approve_owner_capable(self):
        # No owner session: owner on the machine approves via CLI,
        # owner-capable, so the requester claims the empty seat.
        guest = self.request_access()
        rid = guest.pending["request_id"]
        rc, out = self.cli(["pending"])
        self.assertEqual(rc, 0)
        self.assertIn(rid, out)
        rc, out = self.cli(["approve-login", rid, "--owner-capable"])
        self.assertEqual(rc, 0)
        guest.auth = guest.read_until("auth")
        self.assertTrue(guest.auth["ok"])
        self.assertEqual(guest.auth["role"], "owner")

    def test_hum_login_decide_register_enforced(self):
        guest = self.request_access()
        rid = guest.pending["request_id"]
        args = {"request_id": rid, "decision": "deny"}
        # Dressed as a read: refused, request still pending.
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.login.decide", ".kun", args, SECRET))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "register_mismatch")
        self.assertEqual(len(self.srv.list_pending()), 1)
        # .san without approval: refused.
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.login.decide", ".san", args, SECRET))
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "not_approved")
        # Pending list is a .kun read.
        reply = self.srv.hum.receive(at.make_envelope(
            "test", "terminal.login.pending", ".kun", {}, SECRET,
            base=10))
        self.assertTrue(reply["ok"])
        self.assertEqual(
            reply["result"]["pending"][0]["request_id"], rid)
        guest.close()

    # -- automatic rotation -------------------------------------------------
    def test_scheduled_rotation_owner_survives_subordinates_close(self):
        srv = self.make_server(rotate_interval_s=1)
        self.extra_servers.append(srv)
        owner = self.connect(srv=srv)
        sub = self.connect(srv=srv)
        self.assertEqual(srv.active_sessions, 2)
        self.assertTrue(wait_for(lambda: srv.active_sessions == 1,
                                 timeout=4))
        # Owner session survived its own rotation, still in control.
        self.assertEqual(srv.owner_id, owner.auth["session_id"])
        self.assertTrue(owner.owner("list")["ok"])
        # Old token dead; token file holds the live one (recovery).
        self.assertFalse(self.connect(token=TOKEN, srv=srv).auth["ok"])
        fresh = at.read_token_file(self.token_file)
        self.assertNotEqual(fresh, TOKEN)
        self.assertTrue(self.connect(token=fresh, srv=srv).auth["ok"])
        text = self.audit_text()
        self.assertIn("scheduled rotation", text)
        self.assertIn("token rotation source=schedule", text)
        self.assertNotIn(fresh, text)
        sub.close()

    def test_rotation_on_owner_close_default_on(self):
        owner = self.connect()
        sub = self.connect()
        owner.close()
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 0))
        self.assertTrue(wait_for(
            lambda: at.read_token_file(self.token_file) != TOKEN))
        # The token that opened the seat is dead.
        self.assertFalse(self.connect(token=TOKEN).auth["ok"])
        # Recovery: current token from the 0600 file claims the seat.
        fresh = at.read_token_file(self.token_file)
        again = self.connect(token=fresh)
        self.assertEqual(again.auth["role"], "owner")
        text = self.audit_text()
        self.assertIn("auto-rotation on owner close", text)
        self.assertIn("cascade close", text)
        self.assertNotIn(fresh, text)
        sub.close()

    def test_rotation_on_owner_close_can_be_disabled(self):
        srv = self.make_server(rotate_on_owner_close=False)
        self.extra_servers.append(srv)
        owner = self.connect(srv=srv)
        owner.close()
        self.assertTrue(wait_for(lambda: srv.active_sessions == 0))
        time.sleep(0.3)  # no rotation is coming
        self.assertTrue(at.check_token(TOKEN, srv.token))
        again = self.connect(srv=srv)
        self.assertEqual(again.auth["role"], "owner")

    def test_secrets_absent_from_audit_across_flows(self):
        owner = self.connect()
        grant = owner.owner("grant")["grant"]
        guest = self.connect(token=grant)
        fresh = owner.owner("rotate")["new_token"]
        owner.close()  # cascade + auto-rotation
        self.assertTrue(wait_for(lambda: self.srv.active_sessions == 0))
        rotated = at.read_token_file(self.token_file)
        text = self.audit_text()
        for secret in (TOKEN, grant, fresh, rotated):
            self.assertNotIn(secret, text)
        guest.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
