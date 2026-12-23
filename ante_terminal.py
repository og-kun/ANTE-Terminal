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
- Owner-exclusive sessions (v0.3.0): the first token-authenticated
  session claims the owner seat (generation 1) with exclusive control
  privileges (list/kick/revoke/rotate). Later sessions are subordinate
  generations: no owner controls, hard-capped lifetime, and they close
  immediately when the owner session closes. Every session has a hard
  maximum lifetime and an idle timeout, so no session — stolen token
  included — lives forever. Token rotation invalidates the old token
  immediately. Honest limit: a token stolen before the owner claims
  the seat is still total compromise until rotation/expiry; exclusivity
  bounds duration and prevents parallel silent sessions, it does not
  make a stolen token safe.
- Grant-first login + automatic rotation (v0.3.0, unreleased addition):
  the standing token is a standing secret — whoever holds it, holds it
  until rotation; that is the weakness of every API-key-style scheme.
  So routine access should not carry it. The owner mints single-use,
  short-lived session grants (default 5 min) or approves a pending
  login request tap-to-approve style; the token itself stays in its
  0600 file. And the token rotates itself: on a schedule (default
  24h) and when the owner session closes (default on), old token dead
  immediately, so a stolen copy has a shelf life, not forever. The
  owner session survives scheduled/owner-initiated rotation; recovery
  is always reading the current token from the token file on the
  machine. Honest limits: token-file theft is still total until the
  next rotation, and tap-to-approve only works if the owner actually
  reads who is asking — approval fatigue is a real risk, not solved.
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

VERSION = "0.3.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 7681
MIN_TOKEN_LEN = 16
MAX_FAILS = 5
LOCKOUT_SECONDS = 60
SESSION_MAX_DEFAULT = 12 * 3600   # hard session lifetime cap (12h)
SESSION_IDLE_DEFAULT = 2 * 3600   # idle timeout (2h)
GRANT_TTL_DEFAULT = 300           # single-use session grant (5 min)
GRANT_TTL_MAX = 3600
PENDING_LOGIN_TTL_DEFAULT = 120   # tap-to-approve window (2 min)
PENDING_LOGIN_MAX = 16            # concurrent pending requests, total
PENDING_LOGIN_MAX_PER_IP = 3
ROTATE_INTERVAL_DEFAULT = 24 * 3600  # scheduled rotation (24h; 0=off)
# Later sessions while the owner seat is taken: "subordinate" (default,
# lesser-privilege generations that die with the owner) or "refuse"
# (strict one-shell: fail-closed refusal, audited).
SUBORDINATE_POLICIES = ("subordinate", "refuse")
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


def token_file_path() -> Path:
    return Path(
        os.environ.get(
            "ANTE_TERMINAL_TOKEN_FILE",
            str(Path.home() / ".config" / "ante-terminal" / "token"),
        )
    )


def read_token_file(path: Path) -> str:
    """Read a 0600 token file; '' if absent. SystemExit if loose."""
    if not path.is_file():
        return ""
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        raise SystemExit(
            f"refusing: token file {path} is mode {mode:03o}; "
            "must be 0600 (chmod 600 it)"
        )
    return path.read_text(encoding="utf-8").strip()


def write_token_file(path: Path, token: str) -> None:
    """Atomically write the token file, mode 0600 before it lands."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode())
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_token() -> str:
    """Token from env or 0600 file. Fail closed (SystemExit) if absent/weak."""
    token, _from_env = load_token_with_source()
    return token


def load_token_with_source() -> tuple[str, bool]:
    """(token, from_env). Fail closed (SystemExit) if absent/weak."""
    token = os.environ.get("ANTE_TERMINAL_TOKEN", "").strip()
    from_env = bool(token)
    if not token:
        token = read_token_file(token_file_path())
    if len(token) < MIN_TOKEN_LEN:
        raise SystemExit(
            "refusing to start: no token set (fail-closed). Set "
            "ANTE_TERMINAL_TOKEN or write >=16 chars to "
            "~/.config/ante-terminal/token with mode 0600."
        )
    return token, from_env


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
GRANT_TTL = GRANT_TTL_DEFAULT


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

    def _reload(self) -> None:
        # The CLI mints approvals in a separate process while the
        # server runs; without a reload the running server would never
        # see them. Reload-then-mutate keeps both sides honest (the
        # race window between two writers is tiny and a lost mint
        # fails closed: not_approved, nothing runs).
        if self.path and os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as fh:
                    self.store = json.load(fh)
            except (OSError, ValueError):
                pass

    def mint(self, tool: str, args: dict | None) -> str:
        token = secrets.token_hex(16)
        with self.lock:
            self._reload()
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
            self._reload()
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
        # grant hash -> {expiry, owner_capable, source}; plaintext is
        # shown once at mint and never stored or logged.
        self._grants: dict[str, dict] = {}
        self.handlers = {
            "terminal.status": self._status,
            "terminal.exec": self._exec,
            "terminal.session.open": self._session_open,
            "terminal.session.list": self._session_list,
            "terminal.session.revoke_all": self._session_revoke_all,
            "terminal.token.rotate": self._token_rotate,
            "terminal.login.pending": self._login_pending,
            "terminal.login.decide": self._login_decide,
        }

    # -- tools ---------------------------------------------------------
    def _status(self, args: dict) -> dict:
        srv = self.server
        return {
            "version": VERSION,
            "bind": f"{srv.host}:{srv.port}",
            "uptime_s": int(time.time() - srv.started_at),
            "sessions": srv.active_sessions,
            "pending_logins": len(srv.list_pending()),
            "rotate_interval_s": int(srv.rotate_interval_s),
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
        # Grant-first login: mint a single-use, short-lived grant so
        # the standing token never travels for routine access.
        # owner_capable defaults OFF: a grant session is a subordinate
        # generation, and may claim the owner seat only when the owner
        # explicitly minted it owner-capable AND the seat is empty.
        owner_capable = bool(args.get("owner_capable", False))
        ttl = self.server.grant_ttl_s
        if "ttl_s" in args:
            try:
                ttl = decode_number(args["ttl_s"])
            except ValueError:
                raise Denied("bad_args", "ttl_s is not a .hum number")
            ttl = max(30, min(ttl, GRANT_TTL_MAX))
        grant = self.mint_grant(owner_capable=owner_capable, ttl_s=ttl,
                                source=".hum")
        return {"session_grant": grant, "expires_in_s": int(ttl),
                "owner_capable": owner_capable,
                "note": "single-use; present as the WebSocket auth token"}

    def mint_grant(self, owner_capable: bool = False,
                   ttl_s: float | None = None,
                   source: str = "owner") -> str:
        grant = secrets.token_urlsafe(24)
        key = hashlib.sha256(grant.encode()).hexdigest()
        ttl = self.server.grant_ttl_s if ttl_s is None else ttl_s
        self._grants[key] = {
            "expiry": time.time() + ttl,
            "owner_capable": bool(owner_capable),
            "source": source,
        }
        audit(f"grant mint id={key[:8]} source={source} "
              f"owner_capable={bool(owner_capable)} ttl_s={int(ttl)}")
        return grant

    def grant_info(self, candidate) -> dict | None:
        """Peek without consuming (claim may still refuse the session).
        Returns the grant record, or None if unknown/expired."""
        if not isinstance(candidate, str) or not candidate:
            return None
        key = hashlib.sha256(candidate.encode()).hexdigest()
        record = self._grants.get(key)
        if record is None:
            return None
        if record["expiry"] <= time.time():
            del self._grants[key]
            audit(f"grant expired id={key[:8]}; refused")
            return None
        return {**record, "id": key[:8]}

    def grant_valid(self, candidate) -> bool:
        return self.grant_info(candidate) is not None

    def consume_grant(self, candidate) -> bool:
        if not isinstance(candidate, str) or not candidate:
            return False
        key = hashlib.sha256(candidate.encode()).hexdigest()
        record = self._grants.pop(key, None)
        ok = record is not None and record["expiry"] > time.time()
        if ok:
            audit(f"grant used id={key[:8]} "
                  f"owner_capable={record['owner_capable']}")
        return ok

    def clear_grants(self) -> None:
        if self._grants:
            audit(f"grants cleared count={len(self._grants)}")
        self._grants.clear()

    def _login_pending(self, args: dict) -> dict:
        return {"pending": self.server.list_pending()}

    def _login_decide(self, args: dict) -> dict:
        request_id = args.get("request_id")
        decision = args.get("decision")
        if not isinstance(request_id, str) or not request_id:
            raise Denied("bad_args",
                         "terminal.login.decide needs a request_id")
        if decision not in ("approve", "deny"):
            raise Denied("bad_args",
                         "decision must be 'approve' or 'deny'")
        ok, detail = self.server.decide_login(
            request_id, approve=(decision == "approve"),
            owner_capable=bool(args.get("owner_capable", False)),
            by=".hum")
        if not ok:
            raise Denied("no_such_request", detail)
        return {"request_id": request_id, "decision": decision,
                "detail": detail}

    def _session_list(self, args: dict) -> dict:
        return {"sessions": self.server.list_sessions(),
                "owner_present": self.server.owner_id is not None}

    def _session_revoke_all(self, args: dict) -> dict:
        # Machine-side owner act (.san approval minted on this machine):
        # closes EVERY session, owner seat included. This is the remedy
        # if a stolen token claimed the seat first.
        closed = self.server.revoke_all(by=".hum", include_owner=True)
        return {"closed": closed}

    def _token_rotate(self, args: dict) -> dict:
        # The new token is NEVER returned over .hum: whoever holds the
        # envelope secret may be exactly who rotation must lock out.
        # The owner reads it from the 0600 token file on this machine.
        self.server.rotate_token(source=".hum", keep_owner=False)
        return {"rotated": True,
                "note": "old token invalid immediately; all sessions "
                        "closed; read the new token from the token "
                        "file on this machine"}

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


# --- owner-exclusive sessions (v0.3.0) --------------------------------------
# First token-authenticated session claims the owner seat (generation 1
# on a fresh server) and holds exclusive control privileges: list, kick,
# revoke, rotate. Later sessions — same token, or a .hum session grant —
# are subordinate generations: a shell, but no owner controls, a hard
# lifetime cap no later than the owner's, and immediate cascade-close
# when the owner session ends for any reason (disconnect, kick, expiry,
# rotation). Generation numbers are monotonic for the server's lifetime
# so audit events never reuse a generation. A grant session claims the
# owner seat only if its grant was explicitly minted owner-capable and
# the seat is empty; every other grant session is subordinate.

class SessionRecord:
    __slots__ = ("id", "generation", "role", "ip", "auth_kind",
                 "started_at", "last_activity", "expires_at",
                 "conn", "pty", "stop", "closed", "send")

    def __init__(self, generation, role, ip, auth_kind, expires_at):
        self.id = uuid.uuid4().hex[:12]
        self.generation = generation
        self.role = role            # "owner" | "subordinate"
        self.ip = ip
        self.auth_kind = auth_kind  # "token" | "grant"
        self.started_at = time.time()
        self.last_activity = self.started_at
        self.expires_at = expires_at
        self.conn = None
        self.pty = None
        self.stop = threading.Event()
        self.closed = False
        self.send = None  # WS send callback, set after auth

    def describe(self, now=None):
        now = now or time.time()
        return {
            "session_id": self.id,
            "generation": self.generation,
            "role": self.role,
            "auth": self.auth_kind,
            "ip": self.ip,
            "age_s": int(now - self.started_at),
            "idle_s": int(now - self.last_activity),
            "expires_in_s": max(0, int(self.expires_at - now)),
        }


# --- server -----------------------------------------------------------------

class Server:
    def __init__(self, host: str, port: int, token: str,
                 ledger_path: str | None = None,
                 approvals_path: str | None = None,
                 hum_secret: str | None = None,
                 token_file: str | None = None,
                 session_max_s: float | None = None,
                 session_idle_s: float | None = None,
                 subordinate_policy: str | None = None,
                 grant_ttl_s: float | None = None,
                 pending_ttl_s: float | None = None,
                 rotate_interval_s: float | None = None,
                 rotate_on_owner_close: bool | None = None,
                 token_from_env: bool = False,
                 reaper_interval: float = 1.0) -> None:
        self.host, self.port, self.token = host, port, token
        self.fails: dict[str, list[float]] = {}
        self.lock = threading.Lock()
        self.started_at = time.time()
        self.token_file = Path(token_file) if token_file else None
        self._token_mtime = self._stat_token_mtime()
        self.session_max_s = float(
            session_max_s if session_max_s is not None else
            os.environ.get("ANTE_TERMINAL_SESSION_MAX_S",
                           SESSION_MAX_DEFAULT))
        self.session_idle_s = float(
            session_idle_s if session_idle_s is not None else
            os.environ.get("ANTE_TERMINAL_SESSION_IDLE_S",
                           SESSION_IDLE_DEFAULT))
        if self.session_max_s <= 0 or self.session_idle_s <= 0:
            raise ValueError("session lifetimes must be positive")
        self.subordinate_policy = (
            subordinate_policy
            or os.environ.get("ANTE_TERMINAL_SUBORDINATE_SESSIONS",
                              "subordinate"))
        if self.subordinate_policy not in SUBORDINATE_POLICIES:
            raise ValueError(
                f"subordinate policy {self.subordinate_policy!r} not in "
                f"{SUBORDINATE_POLICIES}")
        # Grant-first login + automatic rotation (defaults on).
        self.grant_ttl_s = float(
            grant_ttl_s if grant_ttl_s is not None else
            os.environ.get("ANTE_TERMINAL_GRANT_TTL_S", GRANT_TTL_DEFAULT))
        self.pending_ttl_s = float(
            pending_ttl_s if pending_ttl_s is not None else
            os.environ.get("ANTE_TERMINAL_PENDING_LOGIN_TTL_S",
                           PENDING_LOGIN_TTL_DEFAULT))
        self.rotate_interval_s = float(
            rotate_interval_s if rotate_interval_s is not None else
            os.environ.get("ANTE_TERMINAL_ROTATE_INTERVAL_S",
                           ROTATE_INTERVAL_DEFAULT))
        if rotate_on_owner_close is None:
            rotate_on_owner_close = os.environ.get(
                "ANTE_TERMINAL_ROTATE_ON_OWNER_CLOSE", "1").strip(
                ).lower() not in ("0", "false", "no", "off")
        self.rotate_on_owner_close = bool(rotate_on_owner_close)
        self.token_from_env = token_from_env
        if self.grant_ttl_s <= 0 or self.pending_ttl_s <= 0:
            raise ValueError("grant/pending lifetimes must be positive")
        if self.rotate_interval_s < 0:
            raise ValueError("rotate interval must be >= 0 (0 disables)")
        self._last_rotation = time.time()
        self._rotate_lock = threading.RLock()
        self._rotating = False
        self.sessions: dict[str, SessionRecord] = {}
        self.owner_id: str | None = None
        self.next_generation = 1
        # Pending tap-to-approve login requests:
        # id -> {ip, created_at, expires_at, state, grant, owner_capable}
        # state: pending | approved | denied | timeout. The grant
        # plaintext lives only here, only until the requester consumes
        # it; it is never logged.
        self.pending: dict[str, dict] = {}
        self.reaper_interval = reaper_interval
        self._stopped = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        # Native .hum: envelope secret defaults to the terminal token;
        # ANTE_TERMINAL_HUM_SECRET overrides so the two can rotate apart.
        # When it follows the token, rotation rotates it too, so a stolen
        # token stops signing valid envelopes at the same moment.
        fixed_secret = hum_secret or os.environ.get(
            "ANTE_TERMINAL_HUM_SECRET")
        self._hum_secret_follows_token = not fixed_secret
        self.hum = HumNode(
            self,
            fixed_secret or token,
            ledger_path=ledger_path,
            approvals_path=approvals_path,
        )
        threading.Thread(target=self._reaper, daemon=True).start()

    @property
    def active_sessions(self) -> int:
        with self.lock:
            return len(self.sessions)

    # -- token file / rotation ------------------------------------------
    def _stat_token_mtime(self):
        try:
            return self.token_file.stat().st_mtime if self.token_file \
                else None
        except OSError:
            return None

    def maybe_reload_token_file(self) -> None:
        """Pick up a CLI rotation: token file changed under us."""
        if not self.token_file:
            return
        mtime = self._stat_token_mtime()
        if mtime is None or mtime == self._token_mtime:
            return
        self._token_mtime = mtime
        try:
            fresh = read_token_file(self.token_file)
        except SystemExit:
            audit("token file reload refused: loose permissions; "
                  "keeping current token")
            return
        if len(fresh) < MIN_TOKEN_LEN or check_token(fresh, self.token):
            return
        self._install_token(fresh)
        audit("token rotation detected source=cli-file; old token "
              "invalid; non-owner sessions closed")
        self.revoke_all(by="cli-rotation", include_owner=False)

    def _install_token(self, fresh: str) -> None:
        self.token = fresh
        self._last_rotation = time.time()
        if self._hum_secret_follows_token:
            self.hum.secret = fresh
        self.hum.clear_grants()
        self._clear_pending("token_rotation")

    def rotate_token(self, source: str, keep_owner: bool) -> str:
        """Generate + install a fresh token; old token dies immediately.

        keep_owner=True (owner session, schedule): the owner session
        survives its own rotation — rotation must never lock the owner
        out mid-session — and every subordinate closes.
        keep_owner=False (machine-side owner act via .hum): every
        session closes, owner seat included. Either way the new token
        lands in the 0600 token file; recovery is reading it there.
        Returns the new token to the caller; callers must not log it.
        """
        with self._rotate_lock:
            self._rotating = True
            try:
                fresh = secrets.token_urlsafe(32)
                if self.token_file:
                    write_token_file(self.token_file, fresh)  # atomic 0600
                    self._token_mtime = self._stat_token_mtime()
                self._install_token(fresh)
                audit(f"token rotation source={source}; old token "
                      f"invalid immediately; keep_owner={keep_owner}")
                self.revoke_all(by=f"rotation:{source}",
                                include_owner=not keep_owner)
                return fresh
            finally:
                self._rotating = False

    # -- session registry -------------------------------------------------
    def claim_session(self, ip: str, auth_kind: str,
                      owner_capable: bool = False):
        """(record, None) on success, (None, reason) on refusal.

        Owner seat: first token session, or a grant session whose
        grant was explicitly minted owner-capable — and only while
        the seat is empty. Every other grant session is subordinate.
        """
        now = time.time()
        with self.lock:
            owner = self.sessions.get(self.owner_id) \
                if self.owner_id else None
            if owner is None and (auth_kind == "token"
                                  or (auth_kind == "grant"
                                      and owner_capable)):
                role = "owner"
            elif self.subordinate_policy == "refuse" and self.sessions:
                audit(f"second-session refusal from {ip} auth={auth_kind} "
                      f"policy=refuse owner_gen="
                      f"{owner.generation if owner else '-'}")
                return None, "owner_session_active"
            else:
                role = "subordinate"
            expires = now + self.session_max_s
            if role == "subordinate" and owner is not None:
                # A subordinate can never outlive the owner.
                expires = min(expires, owner.expires_at)
            record = SessionRecord(self.next_generation, role, ip,
                                   auth_kind, expires)
            self.next_generation += 1
            self.sessions[record.id] = record
            if role == "owner":
                self.owner_id = record.id
        if role == "owner":
            audit(f"owner claim gen={record.generation} "
                  f"session={record.id} auth={auth_kind} from {ip}")
        else:
            audit(f"subordinate session gen={record.generation} "
                  f"session={record.id} auth={auth_kind} from {ip}")
        return record, None

    def list_sessions(self) -> list[dict]:
        now = time.time()
        with self.lock:
            records = sorted(self.sessions.values(),
                             key=lambda r: r.generation)
        return [r.describe(now) for r in records]

    # -- pending tap-to-approve logins ------------------------------------
    # A new browser requests access with no token at all. The owner
    # approves or denies from the live owner session (or CLI/.hum on
    # the machine). Approval mints a single-use grant bound to that
    # request; denial and timeout are refusals, audited, fail-closed.
    # This is the general-user path: no 43-char paste, ever. Honest
    # risk: approval fatigue — the prompt shows IP and request id,
    # and the owner must actually look before tapping approve.
    def request_login(self, ip: str):
        """(request_id, None) or (None, reason) if capped/locked out."""
        now = time.time()
        with self.lock:
            self._prune_pending(now)
            live = [p for p in self.pending.values()
                    if p["state"] == "pending"]
            if len(live) >= PENDING_LOGIN_MAX or sum(
                    1 for p in live if p["ip"] == ip
            ) >= PENDING_LOGIN_MAX_PER_IP:
                audit(f"login request refused from {ip} reason=pending_cap")
                return None, "too_many_pending"
            request_id = uuid.uuid4().hex[:8]
            self.pending[request_id] = {
                "ip": ip, "created_at": now,
                "expires_at": now + self.pending_ttl_s,
                "state": "pending", "grant": None,
                "owner_capable": False,
            }
            owner = self.sessions.get(self.owner_id) \
                if self.owner_id else None
        audit(f"login request pending id={request_id} from {ip} "
              f"window_s={int(self.pending_ttl_s)}")
        if owner is not None and owner.send is not None:
            try:
                owner.send(json.dumps({
                    "type": "pending_login", "request_id": request_id,
                    "ip": ip,
                    "expires_in_s": int(self.pending_ttl_s),
                }).encode(), 0x1)
            except OSError:
                pass
        return request_id, None

    def _prune_pending(self, now: float) -> None:
        # Caller holds self.lock. Decided requests are kept briefly so
        # the waiting requester can read its outcome, then dropped.
        for rid in [r for r, p in self.pending.items()
                    if p["state"] != "pending"
                    and now - p["created_at"] > self.pending_ttl_s + 60]:
            del self.pending[rid]

    def list_pending(self) -> list[dict]:
        now = time.time()
        with self.lock:
            self._prune_pending(now)
            return [{
                "request_id": rid, "ip": p["ip"],
                "age_s": int(now - p["created_at"]),
                "expires_in_s": max(0, int(p["expires_at"] - now)),
            } for rid, p in sorted(self.pending.items())
                if p["state"] == "pending"
                and p["expires_at"] > now]

    def decide_login(self, request_id: str, approve: bool,
                     owner_capable: bool = False, by: str = "owner"):
        """(True, detail) or (False, detail). Approval mints the grant
        bound to this request; the requester consumes it itself."""
        now = time.time()
        with self.lock:
            req = self.pending.get(request_id)
            if req is None or req["state"] != "pending":
                return False, "no such pending login request"
            if req["expires_at"] <= now:
                req["state"] = "timeout"
                audit(f"login request timeout id={request_id} "
                      f"from {req['ip']}; refused")
                return False, "login request already expired"
            if approve:
                req["state"] = "approved"
                req["owner_capable"] = bool(owner_capable)
                req["grant"] = self.hum.mint_grant(
                    owner_capable=owner_capable,
                    source=f"pending-login:{by}")
                audit(f"login request approved id={request_id} "
                      f"from {req['ip']} by={by} "
                      f"owner_capable={bool(owner_capable)}")
                return True, "approved; grant minted for the requester"
            req["state"] = "denied"
            audit(f"login request denied id={request_id} "
                  f"from {req['ip']} by={by}")
            return True, "denied"

    def _clear_pending(self, reason: str) -> None:
        with self.lock:
            live = [rid for rid, p in self.pending.items()
                    if p["state"] == "pending"]
            for rid in live:
                self.pending[rid]["state"] = "denied"
                self.pending[rid]["grant"] = None
        if live:
            audit(f"pending logins cleared count={len(live)} "
                  f"reason={reason}")

    def close_session(self, record: SessionRecord, reason: str) -> bool:
        """Idempotent close. Owner close cascades to all subordinates."""
        with self.lock:
            if record.closed or record.id not in self.sessions:
                return False
            record.closed = True
            del self.sessions[record.id]
            cascade = []
            if record.role == "owner" and self.owner_id == record.id:
                self.owner_id = None
                cascade = list(self.sessions.values())
        audit(f"session close gen={record.generation} role={record.role} "
              f"session={record.id} reason={reason}")
        record.stop.set()
        if record.pty is not None:
            record.pty.close()
        if record.conn is not None:
            try:
                record.conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for sub in cascade:
            audit(f"cascade close gen={sub.generation} "
                  f"session={sub.id} reason=owner_closed")
            self.close_session(sub, "owner_closed")
        if record.role == "owner" and self.rotate_on_owner_close \
                and not self._rotating:
            # The token that opened this seat dies with it: a stolen
            # copy is useless from this moment. Recovery is the token
            # file on the machine, or grant-first login. Rotation
            # caused by rotation itself is guarded by _rotating.
            audit(f"auto-rotation on owner close gen={record.generation} "
                  f"reason={reason}")
            self.rotate_token(source="owner-close", keep_owner=False)
        return True

    def kick(self, session_id: str, by: str) -> bool:
        with self.lock:
            record = self.sessions.get(session_id)
        if record is None:
            return False
        audit(f"kick gen={record.generation} role={record.role} "
              f"session={record.id} by={by}")
        return self.close_session(record, f"kicked:{by}")

    def revoke_all(self, by: str, include_owner: bool) -> int:
        with self.lock:
            before = len(self.sessions)
            targets = [r for r in self.sessions.values()
                       if include_owner or r.role != "owner"]
        for record in targets:
            self.close_session(record, f"revoked:{by}")
        # Owner close may cascade/auto-rotate and close the rest;
        # count what actually left the registry.
        closed = before - self.active_sessions
        audit(f"revoke_all by={by} include_owner={include_owner} "
              f"closed={closed}")
        return closed

    def _reaper(self) -> None:
        """Hard + idle expiry, pending-login timeout, scheduled token
        rotation. Expiry kills the PTY; owner expiry cascades like
        any owner close. Scheduled rotation keeps the owner session:
        rotation must never lock the owner out mid-session."""
        while not self._stopped.is_set():
            time.sleep(self.reaper_interval)
            if self._stopped.is_set():
                return
            now = time.time()
            if self.rotate_interval_s > 0 and \
                    now - self._last_rotation >= self.rotate_interval_s:
                audit(f"scheduled rotation interval_s="
                      f"{int(self.rotate_interval_s)}")
                self.rotate_token(source="schedule", keep_owner=True)
                now = time.time()
            with self.lock:
                timed_out = [(rid, p["ip"]) for rid, p
                             in self.pending.items()
                             if p["state"] == "pending"
                             and p["expires_at"] <= now]
                for rid, _ip in timed_out:
                    self.pending[rid]["state"] = "timeout"
            for rid, ip in timed_out:
                audit(f"login request timeout id={rid} from {ip}; "
                      f"refused")
            with self.lock:
                records = list(self.sessions.values())
            for record in records:
                if now >= record.expires_at:
                    audit(f"session expiry gen={record.generation} "
                          f"role={record.role} session={record.id} "
                          f"reason=hard_lifetime")
                    self.close_session(record, "expiry:hard_lifetime")
                elif now - record.last_activity >= self.session_idle_s:
                    audit(f"session expiry gen={record.generation} "
                          f"role={record.role} session={record.id} "
                          f"reason=idle")
                    self.close_session(record, "expiry:idle")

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
        audit(f"grant-first login on (grant ttl {int(self.grant_ttl_s)}s, "
              f"pending window {int(self.pending_ttl_s)}s); "
              f"auto-rotation interval_s={int(self.rotate_interval_s)} "
              f"on_owner_close={self.rotate_on_owner_close}")
        if self.token_from_env and (self.rotate_interval_s > 0
                                    or self.rotate_on_owner_close):
            audit("WARNING: token came from ANTE_TERMINAL_TOKEN env; "
                  "rotation writes the token file, but the env value "
                  "wins at restart — unset it for rotation to stick")
        while not self._stopped.is_set():
            try:
                conn, addr = self.sock.accept()
            except OSError:
                if self._stopped.is_set():
                    return
                # Transient accept errors (client gone before accept,
                # fd pressure) must not deafen the server.
                time.sleep(0.05)
                continue
            threading.Thread(
                target=self.handle, args=(conn, addr[0]), daemon=True
            ).start()

    def close(self) -> None:
        """Stop accepting and stop the reaper (no more rotations)."""
        self._stopped.set()
        try:
            self.sock.close()
        except OSError:
            pass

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
            self.maybe_reload_token_file()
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
        record: SessionRecord | None = None

        def pump_pty() -> None:
            while record is not None and not record.stop.is_set():
                data = record.pty.read_available(0.2)
                if data:
                    record.last_activity = time.time()
                    try:
                        send(data)
                    except OSError:
                        break
                elif record.pty.closed:
                    break
            if record is not None:
                record.stop.set()
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        try:
            while record is None or not record.stop.is_set():
                data = conn.recv(65536)
                if not data:
                    break
                for opcode, payload in reader.feed(data):
                    if opcode == 0x8:  # close
                        if record is not None:
                            record.stop.set()
                        return
                    if opcode == 0x9:  # ping -> pong
                        send(payload, 0xA)
                        continue
                    if record is None:
                        record = self._ws_auth(conn, ip, opcode, payload,
                                               send)
                        if record is None:
                            return
                        threading.Thread(target=pump_pty,
                                         daemon=True).start()
                        continue
                    record.last_activity = time.time()
                    if opcode == 0x1:  # text = JSON control
                        try:
                            msg = json.loads(payload.decode())
                        except (ValueError, UnicodeDecodeError):
                            continue
                        kind = msg.get("type")
                        if kind == "resize":
                            record.pty.resize(msg.get("cols", 80),
                                              msg.get("rows", 24))
                        elif kind == "input":
                            record.pty.write(
                                str(msg.get("data", "")).encode())
                        elif kind == "owner":
                            self._owner_control(record, msg, send)
                    elif opcode == 0x2:  # binary = raw input
                        record.pty.write(payload)
        except (OSError, ValueError):
            pass
        finally:
            if record is not None:
                self.close_session(record, "disconnect")

    def _ws_request_access(self, conn, ip, send):
        """Tap-to-approve: park this connection as a pending login
        until the owner approves/denies or the window closes.
        Approval mints a grant bound to the request, consumed here
        through the normal grant path. Denial/timeout = refusal."""
        request_id, refusal = self.request_login(ip)
        if request_id is None:
            send(json.dumps({"type": "auth", "ok": False,
                             "error": refusal}).encode(), 0x1)
            return None
        send(json.dumps({
            "type": "pending", "request_id": request_id,
            "expires_in_s": int(self.pending_ttl_s),
            "message": "waiting for owner approval",
        }).encode(), 0x1)
        deadline = time.time() + self.pending_ttl_s + 5
        while time.time() < deadline:
            with self.lock:
                req = self.pending.get(request_id)
                state = req["state"] if req else "timeout"
                grant = req["grant"] if req else None
                if state == "approved" and req is not None:
                    req["grant"] = None  # plaintext leaves with requester
            if state == "approved" and grant:
                return self._ws_auth(
                    conn, ip, 0x1,
                    json.dumps({"type": "auth",
                                "token": grant}).encode(), send)
            if state in ("denied", "timeout"):
                if state == "denied":
                    self.record_fail(ip)
                send(json.dumps({
                    "type": "auth", "ok": False,
                    "error": f"login_{state}",
                }).encode(), 0x1)
                return None
            readable, _, _ = select.select([conn], [], [], 0.05)
            if readable:
                # Anything arriving before approval (incl. close)
                # abandons the request; fail-closed.
                with self.lock:
                    req = self.pending.get(request_id)
                    if req is not None and req["state"] == "pending":
                        req["state"] = "denied"
                audit(f"login request abandoned id={request_id} "
                      f"from {ip}")
                return None
        send(json.dumps({"type": "auth", "ok": False,
                         "error": "login_timeout"}).encode(), 0x1)
        return None

    def _ws_auth(self, conn, ip, opcode, payload, send):
        """First message must authenticate — token, single-use grant,
        or a tap-to-approve access request. Returns SessionRecord or
        None. No PTY spawns before auth + seat claim both succeed."""
        self.maybe_reload_token_file()
        auth_kind = None
        candidate = ""
        owner_capable = False
        if opcode == 0x1 and not self.locked_out(ip):
            try:
                msg = json.loads(payload.decode())
                if msg.get("type") == "request_access":
                    return self._ws_request_access(conn, ip, send)
                candidate = msg.get("token", "")
                if msg.get("type") == "auth":
                    if check_token(candidate, self.token):
                        auth_kind = "token"
                    else:
                        info = self.hum.grant_info(candidate)
                        if info is not None:
                            auth_kind = "grant"
                            owner_capable = info["owner_capable"]
            except (ValueError, UnicodeDecodeError):
                auth_kind = None
        if auth_kind is None:
            self.record_fail(ip)
            audit(f"auth FAIL from {ip}")
            send(json.dumps({"type": "auth", "ok": False}).encode(), 0x1)
            return None
        record, refusal = self.claim_session(
            ip, auth_kind, owner_capable=owner_capable)
        if record is None:
            # Correct credential, seat policy says no. Not an auth
            # failure: never counts toward lockout. A grant refused
            # here is not consumed.
            send(json.dumps({"type": "auth", "ok": False,
                             "error": refusal}).encode(), 0x1)
            return None
        if auth_kind == "grant":
            self.hum.consume_grant(candidate)
        record.conn = conn
        record.send = send
        record.pty = PtySession()
        audit(f"auth OK from {ip}; session start gen={record.generation} "
              f"role={record.role}")
        send(json.dumps({
            "type": "auth", "ok": True,
            "session_id": record.id,
            "generation": record.generation,
            "role": record.role,
            "expires_in_s": int(record.expires_at - time.time()),
            "idle_timeout_s": int(self.session_idle_s),
        }).encode(), 0x1)
        return record

    def _owner_control(self, record, msg, send) -> None:
        """Owner-seat-only controls over the owner's own connection:
        list / kick / revoke_all (subordinates) / rotate (owner stays).
        Subordinates attempting these are refused and audited."""
        action = msg.get("action")

        def reply(obj):
            send(json.dumps({"type": "owner", **obj}).encode(), 0x1)

        if record.role != "owner":
            audit(f"owner control denied gen={record.generation} "
                  f"session={record.id} action={action}")
            reply({"ok": False, "error": "owner_only",
                   "message": "subordinate sessions have no owner "
                              "controls"})
            return
        if action == "list":
            reply({"ok": True, "sessions": self.list_sessions(),
                   "pending": self.list_pending()})
        elif action == "grant":
            # Mint a single-use grant for another device/person. The
            # plaintext goes only to the owner seat, once; audit sees
            # only the grant id hash prefix.
            owner_capable = bool(msg.get("owner_capable", False))
            grant = self.hum.mint_grant(owner_capable=owner_capable,
                                        source="owner-session")
            reply({"ok": True, "grant": grant,
                   "expires_in_s": int(self.grant_ttl_s),
                   "owner_capable": owner_capable})
        elif action == "pending":
            reply({"ok": True, "pending": self.list_pending()})
        elif action in ("approve_login", "deny_login"):
            ok, detail = self.decide_login(
                str(msg.get("request_id", "")),
                approve=(action == "approve_login"),
                owner_capable=bool(msg.get("owner_capable", False)),
                by="owner-session")
            reply({"ok": ok, "detail": detail,
                   **({} if ok else {"error": "no_such_request"})})
        elif action == "kick":
            target = str(msg.get("session_id", ""))
            if target == record.id:
                reply({"ok": False, "error": "cannot_kick_self"})
            elif self.kick(target, by="owner"):
                reply({"ok": True, "kicked": target})
            else:
                reply({"ok": False, "error": "no_such_session"})
        elif action == "revoke_all":
            closed = self.revoke_all(by="owner", include_owner=False)
            reply({"ok": True, "closed": closed})
        elif action == "rotate":
            # New token goes only to the owner seat over this
            # connection (loopback/tailnet). Never audit-logged.
            fresh = self.rotate_token(source="owner-session",
                                      keep_owner=True)
            reply({"ok": True, "rotated": True, "new_token": fresh})
        else:
            reply({"ok": False, "error": "unknown_action"})


def _state_path(env_name: str, filename: str) -> str:
    return os.environ.get(
        env_name,
        str(Path.home() / ".local" / "state" / "ante-terminal" / filename),
    )


def _hum_cli(tool: str, register: str, args: dict) -> dict:
    """Owner CLI as a .hum client of the running server: sign with
    the envelope secret (env override, else the token file), mint a
    bound single-use approval on this machine for .san tools, POST
    one envelope to loopback. The standing token itself never travels
    as a login credential; it only signs, from this machine."""
    secret = os.environ.get("ANTE_TERMINAL_HUM_SECRET", "").strip() \
        or read_token_file(token_file_path())
    if len(secret) < MIN_TOKEN_LEN:
        raise SystemExit(
            "refusing: no .hum secret (set ANTE_TERMINAL_HUM_SECRET "
            "or create the 0600 token file)")
    approval = None
    if register == ".san":
        approval = Approvals(_state_path(
            "ANTE_TERMINAL_APPROVALS", "approvals.json")).mint(tool, args)
    env = make_envelope("ante-terminal-cli", tool, register, args,
                        secret, approval=approval, base=10)
    host = os.environ.get("ANTE_TERMINAL_HOST", DEFAULT_HOST)
    if host == "0.0.0.0":
        host = DEFAULT_HOST
    port = int(os.environ.get("ANTE_TERMINAL_PORT", str(DEFAULT_PORT)))
    body = json.dumps(env).encode()
    conn = socket.create_connection((host, port), timeout=10)
    try:
        conn.sendall(
            b"POST /hum HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = conn.recv(65536)
            if not chunk:
                break
            resp += chunk
        head, _, payload = resp.partition(b"\r\n\r\n")
        length = 0
        for line in head.decode("latin-1").split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1])
        while len(payload) < length:
            chunk = conn.recv(65536)
            if not chunk:
                break
            payload += chunk
    finally:
        conn.close()
    return json.loads(payload[:length].decode("utf-8"))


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
    if argv[:1] == ["rotate-token"]:
        # Owner-side, on this machine only: write a fresh token to the
        # 0600 token file atomically and print it once. A running server
        # picks it up on the next auth/.hum request, invalidates the old
        # token, and closes non-owner sessions. (If the server was
        # started with ANTE_TERMINAL_TOKEN in its environment, that env
        # value still wins at restart — unset it or restart after.)
        fresh = secrets.token_urlsafe(32)
        write_token_file(token_file_path(), fresh)
        print(fresh)
        return 0
    if argv[:1] in (["grant"], ["pending"], ["approve-login"],
                    ["deny-login"]):
        # Grant-first owner CLI (server must be running):
        #   grant [--owner-capable] [--ttl SECONDS]  mint single-use grant
        #   pending                                  list login requests
        #   approve-login <id> [--owner-capable]     tap-to-approve
        #   deny-login <id>
        cmd, rest = argv[0], argv[1:]
        owner_capable = "--owner-capable" in rest
        rest = [a for a in rest if a != "--owner-capable"]
        if cmd == "grant":
            args = {"owner_capable": owner_capable}
            if rest[:1] == ["--ttl"] and len(rest) > 1:
                args["ttl_s"] = int(rest[1])
            reply = _hum_cli("terminal.session.open", ".san", args)
            if not reply.get("ok"):
                print(json.dumps(reply), file=sys.stderr)
                return 1
            print(reply["result"]["session_grant"])
            return 0
        if cmd == "pending":
            reply = _hum_cli("terminal.login.pending", ".kun", {})
            print(json.dumps(reply.get("result", reply), indent=2))
            return 0 if reply.get("ok") else 1
        if not rest:
            print(f"usage: {cmd} <request-id>"
                  + (" [--owner-capable]" if cmd == "approve-login"
                     else ""), file=sys.stderr)
            return 2
        args = {"request_id": rest[0],
                "decision": "approve" if cmd == "approve-login"
                else "deny",
                "owner_capable": owner_capable}
        reply = _hum_cli("terminal.login.decide", ".san", args)
        print(json.dumps(reply.get("result", reply), indent=2))
        return 0 if reply.get("ok") else 1
    token, _from_env = load_token_with_source()
    host = os.environ.get("ANTE_TERMINAL_HOST", DEFAULT_HOST)
    port = int(os.environ.get("ANTE_TERMINAL_PORT", str(DEFAULT_PORT)))
    if host == "0.0.0.0":
        audit("WARNING: binding 0.0.0.0 exposes a shell to every interface")
    Server(
        host, port, token,
        ledger_path=_state_path("ANTE_TERMINAL_LEDGER", "ledger.jsonl"),
        approvals_path=_state_path("ANTE_TERMINAL_APPROVALS",
                                   "approvals.json"),
        token_file=str(token_file_path()),
        token_from_env=_from_env,
    ).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
