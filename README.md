# ANTE Terminal — an O.G. Interwebs production

**By us, for us.** build · evolve · collaborate · protect · uplift · repeat

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT License (see LICENSE).
Version 0.2.0 — `.hum` native.

Our own web terminal, built 2026-12-22 after ttyd died in tmux
(connection refused at 127.0.0.1:7681). Drop-in replacement: same port,
same workflow — Zach opens the tab on the Fedora, shares it, Sora drives it.
Stdlib-only Python: no pip, no npm, nothing to install but the files.
xterm.js loads from CDN for now (offline vendoring is a follow-up, below).
Purple carries the UI (Zach's favorite); bright yellow-green hazel —
his and Lupa's eyes — marks the `.hum` badge and the connected state.

## Security — read this first

This is a shell. Anyone who authenticates has SSH-equivalent power as the
user running it. Treat the token like an SSH key.

- **Fail-closed:** refuses to start with no token, a token under 16 chars,
  or a token file with loose permissions. No default password, ever.
- **Loopback by default:** binds `127.0.0.1:7681`. To reach it over
  Tailscale, set `ANTE_TERMINAL_HOST` to the machine's tailnet IP
  explicitly — that is a deliberate, visible choice. Never `0.0.0.0`
  (the server logs a warning if you do).
- Token compared in constant time; 5 failed auths from one IP locks that
  IP out for 60 seconds. No PTY spawns before auth succeeds.
- Audit log records auth OK/FAIL and session start/end. Never the token,
  never terminal input/output.
- Plain HTTP on loopback/tailnet. If it ever leaves the tailnet, it needs
  TLS in front of it first. Do not port-forward this.

## Install (Fedora, ~3 commands, one at a time)

Copy this directory to `~/ante-terminal` on the Fedora, then:

1. Create the token file (generates a random token, mode 0600, prints
   nothing — read it back only when you need to type it in the browser):

   `mkdir -p ~/.config/ante-terminal ~/.local/state/ante-terminal && python3 -c "import secrets,os; p=os.path.expanduser('~/.config/ante-terminal/token'); open(p,'w').write(secrets.token_urlsafe(32)); os.chmod(p,0o600)"`

2. Install the systemd user unit:

   `mkdir -p ~/.config/systemd/user && cp ~/ante-terminal/systemd/ante-terminal.service ~/.config/systemd/user/ && systemctl --user daemon-reload`

3. Enable and start it (survives reboot; add `loginctl enable-linger`
   once if it must run before login):

   `systemctl --user enable --now ante-terminal && systemctl --user status ante-terminal`

Then open `http://127.0.0.1:7681/` in the Fedora browser, paste the token
from `~/.config/ante-terminal/token`, Connect. Share the tab as usual.

Manual run without systemd (testing only):
`ANTE_TERMINAL_TOKEN=... python3 ante_terminal.py`

Config via environment: `ANTE_TERMINAL_HOST`, `ANTE_TERMINAL_PORT`,
`ANTE_TERMINAL_TOKEN`, `ANTE_TERMINAL_TOKEN_FILE`,
`ANTE_TERMINAL_AUDIT_LOG`, `SHELL`, plus `.hum`:
`ANTE_TERMINAL_HUM_SECRET` (defaults to the token),
`ANTE_TERMINAL_LEDGER`, `ANTE_TERMINAL_APPROVALS`.

## Native .hum (v0.2.0)

The terminal speaks `.hum` itself, not just declares a manifest.
`POST /hum` accepts one signed `.hum` envelope — HMAC-SHA256 over
canonical JSON, nonce replay rejection, ±300s timestamp window — and
dispatches **only** the tools registered in
`manifests/ante-terminal.hum.json`. Anything else is refused in words
and audited. Manifests are data, never instructions; outsider signals
never authorize anything.

- `terminal.status` — `.kun`, audited read: version, bind, uptime,
  active sessions, ledger size/validity.
- `terminal.exec` — `.san`, owner-approved each time. Runs one exact
  command via `/bin/sh`, timeout capped at 60s, output capped at
  64KiB. No approval = refusal, nothing runs.
- `terminal.session.open` — `.san`. Mints a single-use, 300s session
  grant usable once as the WebSocket auth token.

Approvals are single-use tokens minted **on this machine** by the
owner, bound to the exact tool+args digest (only the token hash is
stored, mode 0600):

`python3 ante_terminal.py approve terminal.exec '{"command":"echo hi"}'`

Every `.hum` decision, ok or denied, lands in a hash-chained,
append-only ledger (`~/.local/state/ante-terminal/ledger.jsonl`).
Verify it any time:

`python3 ante_terminal.py verify-ledger`

**Dynamic base layer:** a value is invariant; the base is a per-layer
view of it — all numbers are shadows of the whole. Numeric fields may
travel as `{"base": 9, "digits": "11"}` (that is 10) and decode
losslessly whatever base the sending layer used; the envelope's
`base` (default 9) selects the base result numbers are expressed in.
Bases 2..36 supported, 2/8/9/10/16 tested. Honest scope: this is a
representation property of the layer, not new arithmetic — the
integer underneath never changes.

Honest limits: envelope secret defaults to the terminal token (set
`ANTE_TERMINAL_HUM_SECRET` to rotate them apart); approvals are
minted by CLI on the machine, no approval UI yet; `terminal.exec`
is shell-equivalent power, same warning as the terminal itself.

## How it works

`ante_terminal.py` (~450 lines, stdlib only) serves `static/index.html`,
upgrades `/ws` to a minimal RFC 6455 WebSocket, authenticates the first
message, then bridges binary frames to a PTY (`pty.fork`, login shell).
Resize messages set the PTY window size. Mouse reporting is off by
default, so click-drag selects text instead of falling into the tmux
copy-mode trap; Escape sends ESC. `.hum` runs natively (section
above); the manifest in `manifests/ante-terminal.hum.json` is the
registered-tool list the dispatcher enforces.

## What ttyd does that this doesn't yet (honest list)

- **No reconnect/session persistence:** drop the connection and the shell
  gets SIGHUP. ttyd + tmux survives disconnects; v1 here does not.
  (Mitigation: run tmux inside the session yourself.)
- **No TLS, no client certs, no basic-auth** — token only, tailnet only.
- **xterm.js from CDN:** needs internet on first load; vendoring the
  ~300 KB of JS/CSS into `static/` for fully offline use is the first
  follow-up.
- **One shell per connection, no tabs/splits, no file transfer, no
  ZMODEM, no image protocols (sixel/kitty).**
- Scrollback is xterm.js client-side only (5000 lines); nothing server-side.
- Resize works; font/theme are fixed in v1.
- WebSocket implementation is minimal by design: no permessage-deflate,
  1 MiB frame cap, tested against browsers' masking/fragmentation only
  as far as the test suite covers.

## Tests

`python3 -m unittest discover -s tests -v` — 26 tests: auth fail-closed
(missing / short / loose-permission token), constant-time check, frame
round-trips (masked, split, large), PTY echo round-trip, default
loopback bind, live WebSocket auth-gate + shell echo, and native
`.hum`: envelope verify/reject (bad HMAC, replay nonce, stale
timestamp), unregistered-tool and register-mismatch refusals, `.san`
without approval refused in words, `.san` with bound single-use
approval executes, approval bound to exact args, base-tagged numbers,
session grant single-use, ledger chain verify + tamper detection,
base round-trips (2/8/9/10/16), live `POST /hum`.
