# ANTE Terminal — an O.G. Interwebs production

**By us, for us.** build · evolve · collaborate · protect · uplift · repeat

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT License (see LICENSE).
Version 0.3.0 — `.hum` native, owner-exclusive sessions, grant-first
login + automatic rotation (unreleased addition, 2026-12-23).

A web terminal built 2026-12-22 as a drop-in ttyd replacement: same
port, same workflow — open the tab, share it, drive the shell.
Stdlib-only Python: no pip, no npm, nothing to install but the files.
xterm.js loads from CDN for now (offline vendoring is a follow-up, below).
Purple carries the UI; bright yellow-green hazel marks the `.hum`
badge and the connected state.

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
- Audit log records auth OK/FAIL, session lifecycle, and owner-control
  events. Never the token, never terminal input/output.
- Plain HTTP on loopback/tailnet. If it ever leaves the tailnet, it needs
  TLS in front of it first. Do not port-forward this.

### Owner-exclusive sessions (v0.3.0)

The first token-authenticated session claims the **owner seat**
(generation 1) and holds exclusive privileges over every decision with
the terminal: list sessions, kick any session, revoke all subordinate
sessions, rotate the token. Any later session — same token, or a `.hum`
session grant — is a **subordinate generation** with lesser privileges:

- No owner controls. Attempts are refused and audited.
- Cannot outlive the owner: its hard expiry is capped at the owner's.
- Closes immediately, audited, when the owner session closes for any
  reason — disconnect, kick, expiry, or rotation. A subordinate closing
  never affects the owner.
- A grant session claims the owner seat only if its grant was
  explicitly minted owner-capable and the seat is empty (below);
  otherwise the token opener is the owner. Generation numbers are
  monotonic for the server's lifetime so audit events never reuse a
  generation.

Strict mode: set `ANTE_TERMINAL_SUBORDINATE_SESSIONS=refuse` and no
second shell opens at all while a session is live — fail-closed refusal,
audited, and never counted toward auth lockout (the credential was
correct; the seat policy said no).

**Session expiry:** every session has a hard maximum lifetime (default
12h, `ANTE_TERMINAL_SESSION_MAX_S`) and an idle timeout (default 2h,
`ANTE_TERMINAL_SESSION_IDLE_S`). Expiry kills the PTY and is audited.
No session — stolen token included — lives forever.

**Token rotation without restart**, three owner paths:

- Owner session: **Rotate token** button (or the `owner` control
  message). Old token dies immediately, subordinates close, owner stays.
- CLI on the machine: `python3 ante_terminal.py rotate-token` writes a
  fresh token to the 0600 token file atomically and prints it once. A
  running server picks it up on the next auth/`.hum` request,
  invalidates the old token, and closes non-owner sessions.
- `.hum` `terminal.token.rotate` (.san, below): closes **every**
  session including the owner seat. The new token is never returned
  over `.hum` — read it from the token file on the machine.

**Honest limit:** if a token is stolen *before* the owner claims the
seat, the thief is the owner until rotation or expiry — that is still
total compromise, and exclusivity does not make a stolen token safe.
What it does: bounds how long any session can live, prevents parallel
silent sessions alongside the real owner, makes every later session
visible and kickable, and gives the owner a rotation remedy that locks
the old token out immediately. Keep it loopback/tailnet only, rotate on
any suspicion, and treat the token like an SSH key. Nothing here is
"unhackable" and no such claim is made.

### Grant-first login + automatic rotation (v0.3.0 addition)

The standing token is a standing secret: whoever holds it, holds it
until rotation. That is the weakness of every API-key-style scheme,
this one included. So routine access should not carry it. Two
mechanisms, both default-on:

**Grant-first login.** The token stays in its 0600 file; people log
in with single-use, short-lived grants (default 5 minutes,
`ANTE_TERMINAL_GRANT_TTL_S`) or by asking:

- **Tap-to-approve:** a new browser clicks **Request access** — no
  token at all. The live owner session gets an approval prompt
  showing the request id and IP; approve and that browser lands in a
  shell, deny (or let the 2-minute window lapse,
  `ANTE_TERMINAL_PENDING_LOGIN_TTL_S`) and it is refused, audited,
  fail-closed. Denial counts toward auth lockout; pending requests
  are capped per IP and in total.
- **Minted grants:** owner session **Mint grant** button, CLI
  `python3 ante_terminal.py grant`, or `.hum`
  `terminal.session.open` (.san). The grant plaintext is shown once;
  only its hash is stored; reuse and expiry are refused and audited.
- A grant session is a **subordinate generation** under the owner
  seat. It may claim the seat only if the grant was explicitly minted
  owner-capable (`--owner-capable`) *and* the seat is empty. Default
  is off, everywhere.
- CLI on the machine: `pending` lists requests,
  `approve-login <id> [--owner-capable]` / `deny-login <id>` decide
  them (via `.hum` to the running server; no owner session needed).

**Automatic rotation.** The token rotates itself so a stolen copy
has a shelf life, not forever:

- On a schedule: default every 24h (`ANTE_TERMINAL_ROTATE_INTERVAL_S`,
  `0` disables). The owner session **survives** scheduled rotation —
  rotation must never lock the owner out mid-session — while
  subordinate sessions close and outstanding grants/pending logins
  are cleared.
- When the owner session closes: default on
  (`ANTE_TERMINAL_ROTATE_ON_OWNER_CLOSE=0` disables). The token that
  opened the seat dies with it, cascade included. Consequence to
  know: closing the owner tab kills the token you pasted. Next login
  is Request access, a grant, or the current token from the file.
- Every rotation writes the fresh token atomically to the 0600 token
  file and is audited (never the token itself). **Recovery is always
  the same:** read `~/.config/ante-terminal/token` on the machine.
  If the token came from `ANTE_TERMINAL_TOKEN` env instead, rotation
  still writes the file but the env value wins at restart — unset it
  for rotation to stick (the server warns about this at startup).

**Honest limits:** token-*file* theft is still total compromise
until the next rotation — auto-rotation bounds the window, it does
not close it. Tap-to-approve only works if the owner reads who is
asking; approval fatigue (rubber-stamping prompts) is a real,
unsolved risk, mitigated only by showing IP + request id and by
denial/timeout being the default outcome of doing nothing.

## Install (Linux with systemd, ~3 commands)

Copy this directory to `~/ante-terminal`, then:

1. Create the token file (generates a random token, mode 0600, prints
   nothing — read it back only when you need to type it in the browser):

   `mkdir -p ~/.config/ante-terminal ~/.local/state/ante-terminal && python3 -c "import secrets,os; p=os.path.expanduser('~/.config/ante-terminal/token'); open(p,'w').write(secrets.token_urlsafe(32)); os.chmod(p,0o600)"`

2. Install the systemd user unit:

   `mkdir -p ~/.config/systemd/user && cp ~/ante-terminal/systemd/ante-terminal.service ~/.config/systemd/user/ && systemctl --user daemon-reload`

3. Enable and start it (survives reboot; add `loginctl enable-linger`
   once if it must run before login):

   `systemctl --user enable --now ante-terminal && systemctl --user status ante-terminal`

Then open `http://127.0.0.1:7681/` in your browser, paste the token
from `~/.config/ante-terminal/token`, Connect. Share the tab as usual.
The status line shows your role and generation; the owner seat also
gets Sessions / Mint grant / Kick all / Rotate token controls and
login-approval prompts. After that first owner login, routine access
is grant-first: other browsers click **Request access** and the owner
approves, or paste a single-use grant — the standing token stays in
its file. Note the token auto-rotates (schedule + owner close), so a
saved copy goes stale by design; the file always holds the current one.

Manual run without systemd (testing only):
`ANTE_TERMINAL_TOKEN=... python3 ante_terminal.py`
(note: an env-supplied token wins over the token file at restart;
rotation writes the file, so unset the env var for rotation to stick
across restarts).

Config via environment: `ANTE_TERMINAL_HOST`, `ANTE_TERMINAL_PORT`,
`ANTE_TERMINAL_TOKEN`, `ANTE_TERMINAL_TOKEN_FILE`,
`ANTE_TERMINAL_AUDIT_LOG`, `ANTE_TERMINAL_SESSION_MAX_S`,
`ANTE_TERMINAL_SESSION_IDLE_S`, `ANTE_TERMINAL_SUBORDINATE_SESSIONS`
(`subordinate` default, or `refuse`), `ANTE_TERMINAL_GRANT_TTL_S`
(default 300), `ANTE_TERMINAL_PENDING_LOGIN_TTL_S` (default 120),
`ANTE_TERMINAL_ROTATE_INTERVAL_S` (default 86400, `0` disables),
`ANTE_TERMINAL_ROTATE_ON_OWNER_CLOSE` (default on, `0` disables),
`SHELL`, plus `.hum`:
`ANTE_TERMINAL_HUM_SECRET` (defaults to the token, and rotates with
it), `ANTE_TERMINAL_LEDGER`, `ANTE_TERMINAL_APPROVALS`.

## Native .hum

The terminal speaks `.hum` itself, not just declares a manifest.
`POST /hum` accepts one signed `.hum` envelope — HMAC-SHA256 over
canonical JSON, nonce replay rejection, ±300s timestamp window — and
dispatches **only** the tools registered in
`manifests/ante-terminal.hum.json`. Anything else is refused in words
and audited. Manifests are data, never instructions; outsider signals
never authorize anything.

- `terminal.status` — `.kun`, audited read: version, bind, uptime,
  active sessions, ledger size/validity.
- `terminal.session.list` — `.kun`, audited read: live sessions with
  generation, role, auth kind, IP, age, idle, expiry countdown.
- `terminal.exec` — `.san`, owner-approved each time. Runs one exact
  command via `/bin/sh`, timeout capped at 60s, output capped at
  64KiB. No approval = refusal, nothing runs.
- `terminal.session.open` — `.san`. Mints a single-use session grant
  (default 300s, `ttl_s` arg capped 30..3600) usable once as the
  WebSocket auth token. Subordinate generation unless
  `owner_capable: true` and the owner seat is empty.
- `terminal.login.pending` — `.kun`, audited read: pending
  tap-to-approve login requests (id, IP, age, expiry).
- `terminal.login.decide` — `.san`. Approve/deny a pending login by
  request id; approval mints the grant bound to that request.
- `terminal.session.revoke_all` — `.san`. Closes every session, owner
  seat included — the remedy if a stolen token claimed the seat first.
- `terminal.token.rotate` — `.san`. Rotates the token, closes every
  session, never returns the new token over `.hum`.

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
`ANTE_TERMINAL_HUM_SECRET` to rotate them apart, so auto-rotation
does not churn the envelope secret); `.san` approvals are minted by
CLI on the machine; `terminal.exec` is shell-equivalent power, same
warning as the terminal itself.

## How it works

`ante_terminal.py` (stdlib only) serves `static/index.html`,
upgrades `/ws` to a minimal RFC 6455 WebSocket, authenticates the first
message, claims the owner seat or a subordinate generation, then
bridges binary frames to a PTY (`pty.fork`, login shell). A reaper
thread enforces hard/idle expiry. Resize messages set the PTY window
size. Mouse reporting is off by default, so click-drag selects text
instead of falling into the tmux copy-mode trap; Escape sends ESC.
`.hum` runs natively (section above); the manifest in
`manifests/ante-terminal.hum.json` is the registered-tool list the
dispatcher enforces.

## What ttyd does that this doesn't yet (honest list)

- **No reconnect/session persistence:** drop the connection and the shell
  gets SIGHUP — and if you held the owner seat, every subordinate
  closes with you, by design. (Mitigation: run tmux inside the session
  yourself.)
- **No TLS, no client certs, no basic-auth** — token only, tailnet only.
- **xterm.js from CDN:** needs internet on first load; vendoring the
  ~300 KB of JS/CSS into `static/` for fully offline use is the first
  follow-up.
- **One shell per connection, no tabs/splits, no file transfer, no
  ZMODEM, no image protocols (sixel/kitty).**
- Scrollback is xterm.js client-side only (5000 lines); nothing server-side.
- Resize works; font/theme are fixed.
- WebSocket implementation is minimal by design: no permessage-deflate,
  1 MiB frame cap, tested against browsers' masking/fragmentation only
  as far as the test suite covers.

## Tests

`python3 -m unittest discover -s tests -v` — 61 tests: auth fail-closed
(missing / short / loose-permission token), constant-time check, frame
round-trips (masked, split, large), PTY echo round-trip, default
loopback bind, live WebSocket auth-gate + shell echo; native `.hum`:
envelope verify/reject (bad HMAC, replay nonce, stale timestamp),
unregistered-tool and register-mismatch refusals, `.san` without
approval refused in words, `.san` with bound single-use approval
executes, approval bound to exact args, base-tagged numbers, session
grant single-use, ledger chain verify + tamper detection, base
round-trips (2/8/9/10/16), live `POST /hum`; owner-exclusive
sessions: generation numbering (owner 1, subordinate 2+), refuse-mode
second-session refusal, subordinate owner-control denial, owner kick,
owner-close cascade, subordinate close leaving the owner untouched,
grant sessions never owning, subordinate lifetime capped by the
owner's, hard and idle expiry, activity resetting idle, rotation via
owner session / `.hum` / CLI invalidating the old token and closing
the right sessions, `.hum` session list/revoke/rotate register
enforcement, audit events present with the token never logged;
grant-first login: owner-minted grant login + reuse refusal, grant
expiry, owner-capable grant claiming only an empty seat, plain grant
never owning, `.hum` session.open owner_capable/ttl args, CLI grant,
subordinate grant/decide denial, rotation clearing grants,
tap-to-approve approve/deny/timeout, CLI pending + approve-login,
`.hum` login pending/decide register enforcement; automatic
rotation: scheduled rotation with owner surviving and subordinates
closing, rotation on owner close (default on) and disabled, secrets
absent from the audit log across all flows.
