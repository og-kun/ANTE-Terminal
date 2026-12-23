#!/usr/bin/env python3
# © 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE
# MIT License — see LICENSE.
"""ANTE Terminal: a small, auditable web terminal (ttyd replacement).

Stdlib only — no pip installs. HTTP serves one page; a minimal RFC 6455
WebSocket bridge connects xterm.js in the browser to a PTY shell.

Security model (read this): this is a shell. Anyone who authenticates has
exactly the power of an SSH login as the user running this process.
- Fail-closed: refuses to start without a token (>=16 chars) from
  $ANTE_TERMINAL_TOKEN or a 0600 token file.
- Binds 127.0.0.1:7681 by default. Never 0.0.0.0 by default.
  Expose only over Tailscale (bind the tailnet IP explicitly) or SSH tunnel.
- Token compared in constant time; failed attempts rate-limited per IP.
- Auth happens as the first WebSocket message; no PTY is spawned before it.
- Sessions and auth results are audit-logged (never the token, never input).
- Native .hum (v0.2.0): POST /hum accepts signed .hum envelopes and
  dispatches only manifest-registered tools (.kun audited reads, .san
  owner-approved single-use writes), hash-chained ledger, dynamic-base
  numeric layer. See the native .hum section below.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import json
import os
import pty
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.2.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 7681
MIN_TOKEN_LEN = 16
MAX_FAILS = 5
LOCKOUT_SECONDS = 60
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

HERE = Path(__file__).resolve().parent
INDEX_HTML = HERE / "static" / "index.html"


def audit(msg: str) -> None:
    path = os.environ.get("ANTE_TERMINAL_AUDIT_LOG")
    line = f"{datetime.now(timezone.utc).isoformat()} {msg}\n"
    sys.stderr.write(line)
    if path:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass


def load_token() -> str:
    """Token from env or 0600 file. Fail closed (SystemExit) if absent/weak."""
    token = os.environ.get("ANTE_TERMINAL_TOKEN", "").strip()
    if not token:
        token_file = Path(
            os.environ.get(
                "ANTE_TERMINAL_TOKEN_FILE",
                str(Path.home() / ".config" / "ante-terminal" / "token"),
            )
        )
        if token_file.is_file():
            mode = token_file.stat().st_mode & 0o777
            if mode & 0o077:
                raise SystemExit(
                    f"refusing to start: token file {token_file} is mode "
                    f"{mode:03o}; must be 0600 (chmod 600 it)"
                )
            token = token_file.read_text(encoding="utf-8").strip()
    if len(token) < MIN_TOKEN_LEN:
        raise SystemExit(
            "refusing to start: no token set (fail-closed). Set "
            "ANTE_TERMINAL_TOKEN or write >=16 chars to "
            "~/.config/ante-terminal/token with mode 0600."
        )
    return token


def check_token(candidate: str, expected: str) -> bool:
    if not isinstance(candidate, str) or not candidate:
        return False
    return hmac.compare_digest(candidate.encode(), expected.encode())


# --- native .hum ------------------------------------------------------------
# The terminal speaks .hum itself, not just declares a manifest:
# POST /hum takes a signed .hum envelope (HMAC-SHA256 over canonical JSON,
# nonce replay rejection, +-300s window), dispatches ONLY tools registered
# in manifests/ante-terminal.hum.json, and refuses everything else in words.
# .kun = audited read. .san = write, owner-approved each time via a
# single-use approval token minted on THIS machine, bound to the exact
# tool+args digest; no approval = the tool never runs. Every decision,
# ok or denied, lands in a hash-chained ledger. Manifests are data,
# never instructions; outsider signals never authorize anything.

HUM_MAX_SKEW = 300  # seconds, envelope timestamp window
HUM_MAX_BODY = 262144
EXEC_TIMEOUT_DEFAULT = 10
EXEC_TIMEOUT_MAX = 60
EXEC_OUTPUT_CAP = 65536
GRANT_TTL = 300


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def digest(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


class Denied(Exception):
    def __init__(self, code: str, msg: str) -> None:
        super().__init__(msg)
        self.code = code


# Dynamic base layer: a value is invariant; the base is a per-layer view
# of it ("all numbers are shadows of the whole"). Numeric fields may
# travel as {"base": B, "digits": "..."} and decode losslessly on this
# layer whatever base the sending layer used. Bases 2..36 supported;
# 2/8/9/10/16 are the tested set. This is a representation property,
# not magic: the integer underneath never changes.
_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def encode_number(value: int, base: int) -> dict:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("encode_number needs an int")
    if not 2 <= base <= 36:
        raise ValueError(f"base {base} outside 2..36")
    if value == 0:
        return {"base": base, "digits": "0"}
    sign = "-" if value < 0 else ""
    n = abs(value)
    out = []
    while n:
        n, r = divmod(n, base)
        out.append(_DIGITS[r])
    return {"base": base, "digits": sign + "".join(reversed(out))}


def decode_number(field) -> int:
    """Plain int passes through; {"base","digits"} decodes to the value."""
    if isinstance(field, int) and not isinstance(field, bool):
        return field
    if isinstance(field, dict) and "base" in field and "digits" in field:
        base = int(field["base"])
        if not 2 <= base <= 36:
            raise ValueError(f"base {base} outside 2..36")
        return int(str(field["digits"]).strip(), base)
    raise ValueError(f"not a .hum number: {field!r}")


def encode_result_numbers(result: dict, base: int) -> dict:
    """Shallow: top-level ints re-expressed in the envelope's base."""
    if base == 10:
        return result
    return {
        k: (encode_number(v, base)
            if isinstance(v, int) and not isinstance(v, bool) else v)
        for k, v in result.items()
    }


class Ledger:
    """Append-only hash-chained JSONL. Each entry hashes the previous."""

    def __init__(self, path: str | None = None) -> None:
        self.path = path
        self.entries: list[dict] = []
        self.prev = "0" * 64
        self.lock = threading.Lock()
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        entry = json.loads(line)
                        self.entries.append(entry)
                        self.prev = entry["hash"]

    def log(self, register, tool, args, outcome, peer=None) -> dict:
        with self.lock:
            entry = {
                "ts": time.time(), "node": "ante-terminal", "peer": peer,
                "register": register, "tool": tool,
                "args_hash": digest(args or {}), "outcome": outcome,
                "prev": self.prev,
            }
            entry["hash"] = digest(entry)
            self.prev = entry["hash"]
            self.entries.append(entry)
            if self.path:
                parent = os.path.dirname(os.path.abspath(self.path))
                os.makedirs(parent, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, sort_keys=True) + "\n")
            return entry

    def verify(self) -> bool:
        prev = "0" * 64
        for entry in self.entries:
            if entry.get("prev") != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            if digest(body) != entry.get("hash"):
                return False
            prev = entry["hash"]
        return True


def verify_ledger_file(path: str) -> tuple[int, bool]:
    ledger = Ledger(path)
    return len(ledger.entries), ledger.verify()


class Approvals:
    """Owner mints approval tokens ON this machine (CLI `approve`).
    Only the token hash + bound tool/args digest are stored (0600);
    the token is shown once and consumed exactly once."""

    def __init__(self, path: str | None = None) -> None:
        self.path = path
        self.store: dict[str, str] = {}
        self.lock = threading.Lock()
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                self.store = json.load(fh)

    def _save(self) -> None:
        if not self.path:
            return
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.store, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def mint(self, tool: str, args: dict | None) -> str:
        token = secrets.token_hex(16)
        with self.lock:
            self.store[hashlib.sha256(token.encode()).hexdigest()] = digest(
                {"tool": tool, "args": args or {}}
            )
            self._save()
        return token

    def consume(self, token, tool: str, args: dict | None) -> bool:
        if not token or not isinstance(token, str):
            return False
        key = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            bound = self.store.pop(key, None)
            self._save()
        return bound is not None and hmac.compare_digest(
            bound, digest({"tool": tool, "args": args or {}})
        )


def make_envelope(sender: str, tool: str, register: str, args: dict,
                  secret: str, approval: str | None = None,
                  base: int = 9) -> dict:
    """Client side: build + sign a .hum envelope for POST /hum."""
    env = {"hum": "0.2", "from": sender, "tool": tool,
           "register": register, "args": args or {}, "base": base,
           "ts": time.time(), "nonce": uuid.uuid4().hex}
    if approval:
        env["approval"] = approval
    env["sig"] = hmac.new(secret.encode(), canonical(env),
                          hashlib.sha256).hexdigest()
    return env


def verify_envelope(env, secret: str) -> None:
    if not isinstance(env, dict):
        raise Denied("bad_envelope", "envelope is not an object")
    sig = env.get("sig")
    if not sig or not isinstance(sig, str):
        raise Denied("unsigned", "envelope has no signature")
    body = {k: v for k, v in env.items() if k != "sig"}
    want = hmac.new(secret.encode(), canonical(body),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, want):
        raise Denied("bad_signature", "signature mismatch; refusing")
    try:
        ts = float(env.get("ts", 0))
    except (TypeError, ValueError):
        raise Denied("bad_ts", "envelope timestamp is not a number")
    if abs(time.time() - ts) > HUM_MAX_SKEW:
        raise Denied("stale", "envelope outside the +-300s window; refusing")
    if not env.get("nonce"):
        raise Denied("no_nonce", "envelope has no nonce; refusing")


def load_manifest(path: str | None = None) -> dict:
    manifest_path = path or str(HERE / "manifests" / "ante-terminal.hum.json")
    with open(manifest_path, encoding="utf-8") as fh:
        return json.load(fh)


class HumNode:
    """Native .hum dispatcher bound to the terminal server."""

    def __init__(self, server, secret: str, manifest: dict | None = None,
                 ledger_path: str | None = None,
                 approvals_path: str | None = None) -> None:
        if not secret:
            raise ValueError(".hum node requires a non-empty secret")
        self.server = server
        self.secret = secret
        self.manifest = manifest if manifest is not None else load_manifest()
        self.tools = {}
        for tool in self.manifest.get("tools", []):
            register = tool.get("register") or (
                ".kun" if tool.get("class") == "kun" else ".san"
            )
            self.tools[tool["name"]] = {**tool, "register": register}
        self.ledger = Ledger(ledger_path)
        self.approvals = Approvals(approvals_path)
        self._seen: dict[str, float] = {}
        self._grants: dict[str, float] = {}  # grant hash -> expiry
        self.handlers = {
            "terminal.status": self._status,
            "terminal.exec": self._exec,
            "terminal.session.open": self._session_open,
        }

    # -- tools ---------------------------------------------------------
    def _status(self, args: dict) -> dict:
        srv = self.server
        return {
            "version": VERSION,
            "bind": f"{srv.host}:{srv.port}",
            "uptime_s": int(time.time() - srv.started_at),
            "sessions": srv.active_sessions,
            "ledger_entries": len(self.ledger.entries),
            "ledger_valid": self.ledger.verify(),
        }

    def _exec(self, args: dict) -> dict:
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            raise Denied("bad_args", "terminal.exec needs a command string")
        try:
            timeout = decode_number(args.get("timeout_s", EXEC_TIMEOUT_DEFAULT))
        except ValueError:
            raise Denied("bad_args", "timeout_s is not a .hum number")
        timeout = max(1, min(timeout, EXEC_TIMEOUT_MAX))
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", command], capture_output=True,
                text=True, timeout=timeout,
            )
            output, returncode, timed_out = (
                proc.stdout + proc.stderr, proc.returncode, False)
        except subprocess.TimeoutExpired as exc:
            output = (exc.stdout or b"").decode("utf-8", "replace") \
                if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            returncode, timed_out = None, True
        truncated = len(output) > EXEC_OUTPUT_CAP
        return {"returncode": returncode, "timed_out": timed_out,
                "output": output[:EXEC_OUTPUT_CAP], "truncated": truncated}

    def _session_open(self, args: dict) -> dict:
        grant = secrets.token_urlsafe(24)
        self._grants[hashlib.sha256(grant.encode()).hexdigest()] = (
            time.time() + GRANT_TTL
        )
        return {"session_grant": grant, "expires_in_s": GRANT_TTL,
                "note": "single-use; present as the WebSocket auth token"}

    def consume_grant(self, candidate) -> bool:
        if not isinstance(candidate, str) or not candidate:
            return False
        key = hashlib.sha256(candidate.encode()).hexdigest()
        expiry = self._grants.pop(key, None)
        return expiry is not None and expiry > time.time()

    # -- dispatch --------------------------------------------------------
    def receive(self, env, peer: str | None = None) -> dict:
        tool_name = env.get("tool") if isinstance(env, dict) else None
        register = env.get("register") if isinstance(env, dict) else None
        args = env.get("args") if isinstance(env, dict) else None
        try:
            verify_envelope(env, self.secret)
            now = time.time()
            self._seen = {n: t for n, t in self._seen.items()
                          if now - t < HUM_MAX_SKEW * 2}
            if env["nonce"] in self._seen:
                raise Denied("replay", "nonce already seen; refusing")
            self._seen[env["nonce"]] = now
            tool = self.tools.get(tool_name)
            if tool is None:
                raise Denied(
                    "unknown_tool",
                    f"{tool_name!r} is not a registered tool; refusing. "
                    "Registered tools only.",
                )
            if register != tool["register"]:
                raise Denied(
                    "register_mismatch",
                    f"{tool_name} is {tool['register']}; a write cannot "
                    "dress as a read. Refusing.",
                )
            if tool["register"] == ".san" and not self.approvals.consume(
                    env.get("approval"), tool_name, args):
                raise Denied(
                    "not_approved",
                    f"{tool_name} is .san: it needs a single-use owner "
                    "approval token minted on this machine, bound to this "
                    "exact tool and args. None presented or it did not "
                    "match; refusing. Nothing ran.",
                )
            handler = self.handlers.get(tool_name)
            if handler is None:
                raise Denied("no_handler", f"no handler for {tool_name}")
            result = handler(args or {})
            self.ledger.log(register, tool_name, args, "ok", peer)
            audit(f".hum {register} {tool_name} ok from {peer}")
            try:
                base = decode_number(env.get("base", 10))
            except ValueError:
                base = 10
            return {"ok": True, "node": "ante-terminal", "tool": tool_name,
                    "base": base,
                    "result": encode_result_numbers(result, base)}
        except Denied as exc:
            self.ledger.log(register, tool_name, args,
                            f"denied:{exc.code}", peer)
            audit(f".hum {register} {tool_name} denied:{exc.code} from {peer}")
            return {"ok": False, "node": "ante-terminal",
                    "error": {"code": exc.code, "message": str(exc)}}


# --- minimal RFC 6455 framing ---------------------------------------------

def ws_accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key + WS_GUID).encode()).digest()
    return base64.b64encode(digest).decode()


def encode_frame(payload: bytes, opcode: int = 0x2) -> bytes:
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header += struct.pack(">H", n)
    else:
        header.append(127)
        header += struct.pack(">Q", n)
    return bytes(header) + payload


class FrameReader:
    """Incremental parser for client->server frames (clients must mask)."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.fragments = bytearray()
        self.fragment_opcode = None

    def feed(self, data: bytes):
        """Yield (opcode, payload) for complete messages."""
        self.buf += data
        while True:
            frame = self._try_parse()
            if frame is None:
                return
            opcode, payload, fin = frame
            if opcode in (0x8, 0x9, 0xA):  # control frames pass through
                yield opcode, payload
            elif opcode == 0x0:  # continuation
                self.fragments += payload
                if fin:
                    yield self.fragment_opcode or 0x2, bytes(self.fragments)
                    self.fragments = bytearray()
                    self.fragment_opcode = None
            else:
                if fin:
                    yield opcode, payload
                else:
                    self.fragment_opcode = opcode
                    self.fragments = bytearray(payload)

    def _try_parse(self):
        buf = self.buf
        if len(buf) < 2:
            return None
        fin = bool(buf[0] & 0x80)
        opcode = buf[0] & 0x0F
        masked = bool(buf[1] & 0x80)
        length = buf[1] & 0x7F
        pos = 2
        if length == 126:
            if len(buf) < pos + 2:
                return None
            length = struct.unpack(">H", buf[pos:pos + 2])[0]
            pos += 2
        elif length == 127:
            if len(buf) < pos + 8:
                return None
            length = struct.unpack(">Q", buf[pos:pos + 8])[0]
            pos += 8
        if length > 1_048_576:  # 1 MiB cap per frame: fail the connection
            raise ValueError("frame too large")
        mask = b""
        if masked:
            if len(buf) < pos + 4:
                return None
            mask = bytes(buf[pos:pos + 4])
            pos += 4
        if len(buf) < pos + length:
            return None
        payload = bytes(buf[pos:pos + length])
        del buf[:pos + length]
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload, fin


# --- PTY session ------------------------------------------------------------

class PtySession:
    def __init__(self, shell: str | None = None) -> None:
        self.shell = shell or os.environ.get("SHELL", "/bin/bash")
        self.pid, self.fd = pty.fork()
        if self.pid == 0:  # child
            os.environ["TERM"] = "xterm-256color"
            os.environ.setdefault("LANG", "C.UTF-8")
            try:
                os.execv(self.shell, [self.shell, "-l"])
            except OSError:
                os.execv("/bin/sh", ["/bin/sh", "-l"])
            os._exit(127)
        self.closed = False

    def write(self, data: bytes) -> None:
        if not self.closed:
            os.write(self.fd, data)

    def read_available(self, timeout: float = 0.2) -> bytes:
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return b""
        try:
            return os.read(self.fd, 65536)
        except OSError:
            self.closed = True
            return b""

    def resize(self, cols: int, rows: int) -> None:
        cols = max(2, min(int(cols), 1000))
        rows = max(2, min(int(rows), 1000))
        fcntl.ioctl(
            self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0)
        )

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            os.kill(self.pid, signal.SIGHUP)
        except OSError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass
        try:
            os.waitpid(self.pid, os.WNOHANG)
        except OSError:
            pass


# --- server -----------------------------------------------------------------

class Server:
    def __init__(self, host: str, port: int, token: str,
                 ledger_path: str | None = None,
                 approvals_path: str | None = None,
                 hum_secret: str | None = None) -> None:
        self.host, self.port, self.token = host, port, token
        self.fails: dict[str, list[float]] = {}
        self.lock = threading.Lock()
        self.started_at = time.time()
        self.active_sessions = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        # Native .hum: envelope secret defaults to the terminal token;
        # ANTE_TERMINAL_HUM_SECRET overrides so the two can rotate apart.
        self.hum = HumNode(
            self,
            hum_secret or os.environ.get("ANTE_TERMINAL_HUM_SECRET") or token,
            ledger_path=ledger_path,
            approvals_path=approvals_path,
        )

    def locked_out(self, ip: str) -> bool:
        now = time.time()
        with self.lock:
            recent = [t for t in self.fails.get(ip, []) if now - t < LOCKOUT_SECONDS]
            self.fails[ip] = recent
            return len(recent) >= MAX_FAILS

    def record_fail(self, ip: str) -> None:
        with self.lock:
            self.fails.setdefault(ip, []).append(time.time())

    def serve_forever(self) -> None:
        audit(f"ANTE Terminal v{VERSION} — an O.G. Interwebs production "
              f"(.hum native) listening on {self.host}:{self.port}")
        audit("By us, for us — build · evolve · collaborate · protect · "
              "uplift · repeat")
        while True:
            conn, addr = self.sock.accept()
            threading.Thread(
                target=self.handle, args=(conn, addr[0]), daemon=True
            ).start()

    def handle(self, conn: socket.socket, ip: str) -> None:
        try:
            conn.settimeout(30)
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                request += chunk
            head = request.decode("latin-1", "replace")
            lines = head.split("\r\n")
            method, path = (lines[0].split(" ") + ["", ""])[:2]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if headers.get("upgrade", "").lower() == "websocket" and path.startswith("/ws"):
                self.handle_ws(conn, ip, headers)
            elif method == "POST" and path == "/hum":
                self.handle_hum(conn, ip, headers, request)
            elif method == "GET" and path in ("/", "/index.html"):
                body = INDEX_HTML.read_bytes()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"Content-Security-Policy: default-src 'self' https://cdn.jsdelivr.net; "
                    b"script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                    b"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                    b"connect-src 'self' ws: wss:\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode() + body
                )
            elif method == "GET" and path == "/healthz":
                body = json.dumps({
                    "ok": True, "name": "ANTE Terminal",
                    "production": "an O.G. Interwebs production",
                    "slogan": "By us, for us",
                    "tenets": ["build", "evolve", "collaborate",
                               "protect", "uplift", "repeat"],
                    "hum": "native", "version": VERSION,
                    "copyright": "© 2026 Zachary Scott Nelson "
                                 "(O.G. Interwebs) / ANTE",
                    "license": "MIT",
                }).encode()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode() + body
                )
            else:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def handle_hum(self, conn: socket.socket, ip: str, headers: dict,
                   request: bytes) -> None:
        """POST /hum: one signed .hum envelope in, one JSON reply out."""
        try:
            length = int(headers.get("content-length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > HUM_MAX_BODY:
            body = json.dumps({"ok": False, "error": {
                "code": "bad_body",
                "message": "POST /hum needs a JSON envelope body"}}).encode()
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                         b"Content-Type: application/json\r\n"
                         + f"Content-Length: {len(body)}\r\n\r\n".encode()
                         + body)
            return
        payload = request.split(b"\r\n\r\n", 1)[1]
        while len(payload) < length:
            chunk = conn.recv(min(65536, length - len(payload)))
            if not chunk:
                break
            payload += chunk
        try:
            env = json.loads(payload[:length].decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            env = None
        if env is None:
            reply = {"ok": False, "error": {"code": "bad_json",
                                            "message": "body is not JSON"}}
            status = b"400 Bad Request"
        elif self.locked_out(ip):
            reply = {"ok": False, "error": {"code": "locked_out",
                                            "message": "too many failures"}}
            status = b"429 Too Many Requests"
        else:
            reply = self.hum.receive(env, peer=ip)
            if reply.get("ok"):
                status = b"200 OK"
            else:
                status = b"403 Forbidden"
                if reply["error"]["code"] in ("bad_signature", "unsigned"):
                    self.record_fail(ip)
        body = json.dumps(reply).encode()
        conn.sendall(b"HTTP/1.1 " + status + b"\r\n"
                     b"Content-Type: application/json\r\n"
                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

    def handle_ws(self, conn: socket.socket, ip: str, headers: dict) -> None:
        key = headers.get("sec-websocket-key", "")
        if not key:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        conn.sendall(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {ws_accept_key(key)}\r\n\r\n"
            ).encode()
        )
        conn.settimeout(None)
        send_lock = threading.Lock()

        def send(payload: bytes, opcode: int = 0x2) -> None:
            with send_lock:
                conn.sendall(encode_frame(payload, opcode))

        reader = FrameReader()
        session: PtySession | None = None
        authed = False
        stop = threading.Event()

        def pump_pty() -> None:
            while not stop.is_set() and session is not None:
                data = session.read_available(0.2)
                if data:
                    try:
                        send(data)
                    except OSError:
                        break
                elif session.closed:
                    break
            stop.set()

        try:
            while not stop.is_set():
                data = conn.recv(65536)
                if not data:
                    break
                for opcode, payload in reader.feed(data):
                    if opcode == 0x8:  # close
                        stop.set()
                        break
                    if opcode == 0x9:  # ping -> pong
                        send(payload, 0xA)
                        continue
                    if not authed:
                        ok = False
                        if opcode == 0x1 and not self.locked_out(ip):
                            try:
                                msg = json.loads(payload.decode())
                                candidate = msg.get("token", "")
                                # Owner token, or a single-use .hum
                                # terminal.session.open grant.
                                ok = msg.get("type") == "auth" and (
                                    check_token(candidate, self.token)
                                    or self.hum.consume_grant(candidate)
                                )
                            except (ValueError, UnicodeDecodeError):
                                ok = False
                        if not ok:
                            self.record_fail(ip)
                            audit(f"auth FAIL from {ip}")
                            send(json.dumps({"type": "auth", "ok": False}).encode(), 0x1)
                            return
                        authed = True
                        audit(f"auth OK from {ip}; session start")
                        with self.lock:
                            self.active_sessions += 1
                        session = PtySession()
                        send(json.dumps({"type": "auth", "ok": True}).encode(), 0x1)
                        threading.Thread(target=pump_pty, daemon=True).start()
                        continue
                    if opcode == 0x1:  # text = JSON control
                        try:
                            msg = json.loads(payload.decode())
                        except (ValueError, UnicodeDecodeError):
                            continue
                        if msg.get("type") == "resize" and session:
                            session.resize(msg.get("cols", 80), msg.get("rows", 24))
                        elif msg.get("type") == "input" and session:
                            session.write(str(msg.get("data", "")).encode())
                    elif opcode == 0x2 and session:  # binary = raw input
                        session.write(payload)
        except (OSError, ValueError):
            pass
        finally:
            stop.set()
            if session is not None:
                session.close()
                with self.lock:
                    self.active_sessions = max(0, self.active_sessions - 1)
                audit(f"session end from {ip}")


def _state_path(env_name: str, filename: str) -> str:
    return os.environ.get(
        env_name,
        str(Path.home() / ".local" / "state" / "ante-terminal" / filename),
    )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["verify-ledger"]:
        path = argv[1] if len(argv) > 1 else _state_path(
            "ANTE_TERMINAL_LEDGER", "ledger.jsonl")
        count, valid = verify_ledger_file(path)
        print(json.dumps({"ledger": path, "entries": count, "valid": valid}))
        return 0 if valid else 1
    if argv[:1] == ["approve"]:
        # Owner-side, on this machine only: mint a single-use .san
        # approval bound to exact tool+args. Usage:
        #   ante_terminal.py approve terminal.exec '{"command":"echo hi"}'
        if len(argv) < 2:
            print("usage: approve <tool> [args-json]", file=sys.stderr)
            return 2
        args = json.loads(argv[2]) if len(argv) > 2 else {}
        approvals = Approvals(_state_path(
            "ANTE_TERMINAL_APPROVALS", "approvals.json"))
        print(approvals.mint(argv[1], args))
        return 0
    token = load_token()
    host = os.environ.get("ANTE_TERMINAL_HOST", DEFAULT_HOST)
    port = int(os.environ.get("ANTE_TERMINAL_PORT", str(DEFAULT_PORT)))
    if host == "0.0.0.0":
        audit("WARNING: binding 0.0.0.0 exposes a shell to every interface")
    Server(
        host, port, token,
        ledger_path=_state_path("ANTE_TERMINAL_LEDGER", "ledger.jsonl"),
        approvals_path=_state_path("ANTE_TERMINAL_APPROVALS",
                                   "approvals.json"),
    ).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
