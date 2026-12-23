# Changelog — ANTE Terminal

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT License.

## 0.3.0 — 2026-12-22 (unreleased; addition 2026-12-23)

Grant-first login + automatic rotation (2026-12-23 addition, same
unreleased version):

- Grant-first login is the recommended routine path; the standing
  token stays in its 0600 file. Single-use grants (default 5 min)
  minted from the owner session (Mint grant), CLI `grant`, or `.hum`
  `terminal.session.open` (extended with `owner_capable` default off
  and `ttl_s`); reuse/expiry refused and audited; plaintext never
  stored or logged.
- Tap-to-approve pending logins: a browser requests access with no
  token; the owner approves/denies from the live owner session prompt
  or CLI `pending` / `approve-login` / `deny-login` (via new `.hum`
  tools `terminal.login.pending` .kun, `terminal.login.decide` .san).
  Approval mints a grant bound to the request; denial/timeout is a
  fail-closed refusal, audited. Grant sessions are subordinate unless
  explicitly owner-capable and the seat is empty.
- Automatic rotation, default on: scheduled (default 24h,
  `ANTE_TERMINAL_ROTATE_INTERVAL_S`, 0 disables; owner session
  survives, subordinates close, grants/pending cleared) and on
  owner-session close (`ANTE_TERMINAL_ROTATE_ON_OWNER_CLOSE=0`
  disables). Old token invalid immediately; fresh token only in the
  0600 file; recovery is reading that file. Env-token restart caveat
  documented and warned at startup.
- Approvals store now reloads from disk on mint/consume so CLI-minted
  `.san` approvals are seen by the running server.
- Honest limits: token-file theft is total until next rotation;
  approval fatigue is mitigated (IP + request id shown, inaction =
  refusal), not solved.

Owner-exclusive session control.

- First token-authenticated session claims the owner seat (generation 1)
  with exclusive privileges: list sessions, kick, revoke subordinate
  sessions, rotate the token. Later sessions are subordinate generations
  with lesser privileges — no owner controls, cannot outlive the owner,
  and close immediately, audited, when the owner session closes.
- Optional strict policy (`ANTE_TERMINAL_SUBORDINATE_SESSIONS=refuse`):
  no second shell at all while a session is live; refusal is audited
  and never counts toward auth lockout.
- Session expiry: hard maximum lifetime (default 12h) and idle timeout
  (default 2h), owner-configurable. Expiry kills the PTY, audited.
- Token rotation without restart: owner session, CLI `rotate-token`,
  or `.hum` `terminal.token.rotate` (.san). Fresh token written
  atomically to the 0600 token file; old token invalid immediately;
  grants cleared. Machine-side rotation (.hum/CLI) closes every
  session including the owner seat; owner-session rotation keeps the
  owner and closes subordinates. The new token is never returned
  over `.hum`.
- New `.hum` tools: `terminal.session.list` (.kun),
  `terminal.session.revoke_all` (.san, closes every session),
  `terminal.token.rotate` (.san). Existing tools unchanged.
- New audit events: owner claim, subordinate session, second-session
  refusal, kick, cascade close, expiry, rotation, owner-control denial.
  Audit log still never records the token or terminal input/output.
- Honest limit unchanged in kind: a token stolen before the owner
  claims the seat is total compromise until rotation or expiry.
  Exclusivity bounds duration and prevents parallel silent sessions;
  it does not make a stolen token safe.

## 0.2.0 — 2026-12-22

- Native `.hum`: `POST /hum` signed envelopes, registered tools only
  (`terminal.status` .kun, `terminal.exec` .san,
  `terminal.session.open` .san), hash-chained ledger, dynamic-base
  numeric layer.
- ANTE branding, health endpoint, systemd user unit.

