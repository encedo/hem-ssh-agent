# hem-ssh-agent - design

Started 2026-11-21. Design decisions and open questions.

## Goal

Developers use SSH keys that live in an Encedo HEM for `ssh`, `git` over SSH
and git commit signing, with every existing client unchanged. The private key
never leaves the HEM; the agent only forwards signing requests.

## Decisions

1. **An SSH agent**, not a PKCS#11 module or an SSH wrapper. One process holds
   the HEM session; every client that speaks to an agent works: OpenSSH `ssh`,
   `scp`, `git`, `ssh-keygen -Y sign` (commit signing), VS Code Remote,
   PuTTY / plink / WinSCP / TortoiseGit through Pageant.
2. **PKCS#11 is a separate, independent path** (the HEM PKCS#11 library, after
   firmware 1.3 testing). The agent does not depend on it.
3. **Rust**, on [hem-sdk-rust](https://github.com/encedo/hem-sdk-rust), taken
   as a git submodule (`hem-sdk-rust/`). Everything that talks to the HEM goes
   in the SDK, not here; this repo holds the agent protocol, the platform
   transports and the configuration.
4. **Three platforms**: Windows, Linux, macOS, with as much common code as
   possible: only the transport layer (and, if one is needed, the prompt) is
   platform-specific. Development and first tests on the Windows machine,
   then Linux (a VM on macOS), then macOS.
5. **GUI reused, not new: encedo-wg-hsm's** (Go + Fyne; decided
   2026-11-21 over onchato's Tauri). A separate process in `gui/`; the agent
   stays headless and gets a control channel (below).
6. **Key types: Ed25519 and post-quantum pairs.**
   `ssh-ed25519`: the HEM signs pure Ed25519 (`POST /api/crypto/exdsa/sign`,
   `alg: "Ed25519"`, RFC 8032), exactly what SSH needs.
   `ssh-mldsa44-ed25519` (OpenSSH 10.6+): two
   HEM keys, each signing the composite digest (`pqc/mldsa/sign` with a
   context, then `exdsa/sign`); `src/composite.rs`, [PQC-ANALYSIS.md](PQC-ANALYSIS.md).
   `ssh-mldsa87-p384` (OpenSSH 10.7+): the same with an ML-DSA-87 and a P-384
   key (`SHA384WithECDSA`). ECDSA P-256 later.
7. **MIT licence.**

## How it works

```
ssh / git / ssh-keygen / plink
        |  ssh-agent protocol (draft-ietf-sshm-ssh-agent)
        v
hem-ssh-agent  --- transport: unix socket | Windows named pipe | Pageant
        |  hem-sdk-rust (HTTPS, JSON)
        v
HEM: GET  /api/keymgmt/get/<kid>      public key        (scope keymgmt:use:<kid>)
     POST /api/crypto/exdsa/sign      Ed25519 signature (scope keymgmt:use:<kid>)
     POST /api/crypto/pqc/mldsa/sign  ML-DSA signature, post-quantum keys
```

Agent protocol messages handled:

| Request | Answer |
|---|---|
| `REQUEST_IDENTITIES` (11) | `IDENTITIES_ANSWER` (12): the configured HEM keys from their public keys in the configuration |
| `SIGN_REQUEST` (13) | `SIGN_RESPONSE` (14): `string "ssh-ed25519"` + `string sig(64)`, or the composite signature under the name asked for |
| `LOCK` (22), `UNLOCK` (23) | `SUCCESS` (6): `ssh-add -x` / `-X`, see below |
| anything else (add / remove / extensions) | `FAILURE` (5) - keys are managed on the HEM, not through the agent |

Size: an SSH user-auth blob is a few hundred bytes and `ssh-keygen -Y sign`
signs an SSHSIG structure holding a hash of the message, so the HEM's
2048-byte `msg` limit is never reached.

## Authorisation and tokens

Every sign needs a token with scope `keymgmt:use:<kid>` (role M is refused).
Two ways to get one, both from hem-sdk-rust:

- **Password** (`auth = "password"`, `authorize_password`): the agent starts
  **locked** (no keys listed, as a locked OpenSSH agent). `ssh-add -X` sends
  the HEM password over the agent socket / pipe (OpenSSH's own prompt, no UI
  of ours); the agent keeps the per-boot session secret
  `K_s = X25519(user_sk, spk)` (DEV-532: not the password, not the key derived
  from it; a HEM restart ends it) and
  mints a token of `ttl` seconds whenever the last one has expired.
  `ssh-add -x` drops the session secret and the token (the lock passphrase is
  not used). `run --login` asks on the terminal instead. Works air-gapped.
- **Phone approval** (`auth = "remote"`, `authorize_remote`, broker +
  encedo-authenticator): no password on the computer. When a sign needs a
  new token the phone shows a note and asks for biometrics (`uv=bio`, or
  `pin`); the token lifetime is the phone's answer (1 h seen), so the phone
  asks once per token, not per sign. `ssh-add -x` drops the token. The
  agent waits `approve_timeout` seconds (default 90; hem-sdk-js 60 s was
  too short in tests - approvals took 20-44 s and two ran out); sshd's
  default `LoginGraceTime` is 120 s.
- **Phone first, password as the fallback** (`auth = "remote+password"`,
  decided 2026-11-22): a sign without a valid token asks the phone, as
  `remote`. With no phone at hand, *Use password* (the tray menu or the
  window's phone countdown, shown
  while the phone is asked; control op `use_password`) stops the wait at
  once - the request is dropped and hem-sdk-rust withdraws it on the broker
  (`DELETE /notify/event/{id}`), so the phone stops showing it and a late
  answer changes nothing - and opens the window with the password's modal. The waiting signs
  are held, not failed: they take the token the window hands over, up to
  `approve_timeout` from the click, so `ssh` / `git commit` finish without
  a retry; Lock or closing the window ends them unsigned at once. A token
  handed over while the phone is asked (the window's *Unlock* or
  `ssh-add -X`) ends the phone wait the same way. Password tokens live
  `ttl`, phone tokens the phone's lifetime; after a password token expires
  the phone is asked again, unless it was unlocked *Until Lock*
  (the window keeps renewing) or `ssh-add -X` / `run --login` gave the agent
  the session secret (until Lock or a HEM restart). Keys are listed without
  a token, as in `remote`.

The note is read from the data to sign, nothing invented (`src/note.rs`):
an SSH user-auth request (RFC 4252 section 7) gives
`ssh login as <user> · <key label> · <computer>`, an SSHSIG (PROTOCOL.sshsig)
`sign (<namespace>) · ...`, e.g. `sign (git)`, anything else `sign · ...`.
The server's host name is not in the signed data, so it cannot be shown.

One token carries the scopes of all configured keys (up to 8 keys).
The agent keeps the last token while it is valid: a sign within its lifetime
needs no check-in, no login and no phone. Parallel signs wait for one token,
so the phone asks once.

**Check-in before every new token** (`hem_checkin`, it also sets the HEM
clock): required in remote mode, tried in password mode and skipped with a
warning when the broker is unreachable (air gap).

On the first token the agent compares each configured public key with the
HEM's and refuses to sign on a mismatch.

## Control channel (the GUI)

The GUI (`gui/`, Go + Fyne, from encedo-wg-hsm) is a separate process; the
agent stays headless and is driven over a second pipe / socket
(`src/control.rs`): `\\.\pipe\hem-ssh-agent-control` (Windows, the same
access list as the agent's pipe) or `hem-ssh-agent-control.sock` next to the
agent's socket (unix, 0600); `control` in `config.toml` or `run --control`
overrides it. The framing and message shape are encedo-wg-hsm
`internal/ipc`'s: a four-byte big-endian length, then JSON, at most 64 KiB.

| Request | Answer |
|---|---|
| `{"op":"whoami"}` | `reply` with `build` and `who` (the caller's SID and pid on Windows, uid and pid on unix) |
| `{"op":"watch"}` | `reply`, then an `event` snapshot now and on every change |
| `{"op":"token","build":{...},"token":"...","source":"phone"}` | `reply` ok, or `kind` `build` / `invalid_arg` / a hem-sdk code; `source` (`password` when absent, or `phone`) is what the snapshot reports |
| `{"op":"lock"}` | `reply`; drops the token and the session secret |
| `{"op":"use_password"}` | `reply`; `remote+password`: stops asking the phone, the waiting signs take the next token |
| `{"op":"reload"}` | `reply`; reads `config.toml` and the window's `chosen.toml` again and serves the HEM and keys they name now (locks first) |
| `{"op":"unlock_phone"}` | `reply` at once; remote modes: asks the phone for a token now (*Approve on phone*), the wait and its end show in the snapshot |

The snapshot (`Status`): `state` (`unconfigured`: no HEM or no keys yet /
`locked` / `ready` / `waiting` for the phone or the password), `auth` (`password` / `remote` / `remote+password`),
`url` (the HEM the window logs in to), `ttl` (when the password may be used:
the lifetime to ask for), `keys` (kid, comment), `expires_at` (unix seconds, read from
the token), `source` (with `expires_at`: where the token came from, `phone` or
`password`), `kept` (the session secret is kept, `ssh-add -X`: tokens without the
phone until Lock), `pending` (the note on the phone, since when, and `password`
once *Use password* was chosen), `last` (the
last sign's note, `signed` / `unlocked` / `denied` / `timeout` / `locked` /
`no_route` (macOS: the HEM is not there or Local Network is not allowed) /
`failed`, and when), `url_fixed` / `keys_fixed` (the configuration names
them: the window shows them and does not change them), `chosen` (where the
window writes its choice). A whole snapshot every time, never a delta.

**Only the token crosses.** The window logs in to the HEM itself (password,
via hem-sdk-go, check-in first) and hands over a token holding
`keymgmt:use:<kid>` for every served key; the agent checks `exp`, the
scopes and, through the HEM, the configured public keys. No password and no
session secret are ever sent (`Request` refuses unknown fields). When the token
expires, new signs fail until the window - or `ssh-add -X` - gives another;
the agent has nothing to renew it with. A window from a different build is
refused a `token` (`build` names both).

**One lifetime** (owner, 2026-12-30): *Unlock for* in Settings (`ttl`). A password token lives that long; the phone is
asked for it (`ttl=` in the request's ctx, `unlock_phone` with `ttl`) and its
answer decides - the window shows the token's own expiry.

**Until Lock** (one of its choices, with the password only; a preference of
the window's, `ttl` is then 12 h): the window keeps the per-boot
session secret made from the password - never the password, a HEM restart
ends it - in its own memory and
hands the agent a fresh token (check-in, no token cache) a fifth of the
lifetime before each expires (10 s .. 1 min), at once after an agent
restart. It forgets the key on Lock (tray or window), on a lock before the
token ran out (`ssh-add -x`), when the HEM asks for the password again, and
on Quit. Still only tokens cross the channel.

**The window starts the agent.** When the control channel does not answer
at its start, the window runs the agent beside it (`hem-ssh-agentw.exe run`
on Windows, `hem-ssh-agent run --log-file ...` on unix; `-config` is passed
on), detached, so the agent outlives the window; later a tray item does it
again. macOS judges the agent's local network connections by the window that
started it and refuses them once that window has quit ("no route", whatever
Settings say): a new window replaces such an agent (`gui/orphan_darwin.go`) -
at once when it holds no token or is another build (an update), otherwise at
its first `no_route`. So on macOS Quit stops the agent the window started; on
Windows and Linux the agent runs on.
`-no-start` turns it off. `install` (Windows) puts the window in the
Run key when it sits next to `hem-ssh-agent.exe`, else the agent; Linux
and macOS log on through `gui/linux` (XDG autostart) and `gui/macos`
(LaunchAgent).

## Pageant (Windows)

`pageant = true` in `config.toml` also answers PuTTY, plink, WinSCP and
TortoiseGit (`src/pageant.rs`): a hidden top-level window of class and
title `Pageant`, `WM_COPYDATA` with a file mapping, exactly as PuTTY 0.85's
client and server do (windows/agent-client.c, windows/pageant.c): the
mapping must be owned by this user's SID or by the owner of the agent's
process, a length beyond the mapping is answered `FAILURE` unread, the
request is copied out before it is parsed. PuTTY 0.75+ tries Pageant's
named pipe first and falls back to the window, so the window serves old
and new clients. **It stays off while a Pageant runs** (logged): two
windows of that name and neither is reliably found, and the person's
Pageant is never displaced. Forwarding other keys to a running Pageant is
not done.

## Configuration

`config.toml` in `%APPDATA%\hem-ssh-agent\` (Windows) or
`~/.config/hem-ssh-agent/` (Linux, macOS); `--config` overrides. Format in
`src/config.rs`: `url`, `auth`, `uv`, `ttl`, `approve_timeout`, `listen`,
`control`, `pageant`, and `[[key]]` entries
with `kid` and `pubkey` (the line `hem-ssh-agent pubkey` prints). The public
key is in the file so the agent lists keys without a token: no phone prompt
just to list. A post-quantum key's `kid2` (its Ed25519 or P-384 half) may be
left out: `run` and `reload` read it from the description of `kid`, without a
login, and wait for the HEM at start when it does not answer. A HEM that lists
no keys without a login (`allow_keysearch` off) needs `kid2` in the file.

`keys`, `new` and `pubkey` take the address and `auth` from the same places as
the agent; the window's `auth` only for the HEM it was chosen for. `new`
(`src/newkey.rs`) makes the key the window makes, `lock` is the control
channel's `lock`.

`url` and `[[key]]` may be left out (no file at all: password mode). The
window then shows an address field and *Keys...*: it searches the HEM
for its SSH keys by description - without a token when the HEM allows it
(`allow_keysearch`, a prefix of 6 bytes or more), otherwise with a
`keymgmt:search` token (the password typed, or the phone). The descriptions
(owner, 2026-12-16; `gui/descr.go`, at most 128 bytes):

| Key | Description |
|---|---|
| classic, Ed25519 | `ETSSSH:<label>[,[<login>@]<host>[:<port>]]` |
| post-quantum, ML-DSA-44 or ML-DSA-87 | `ETSSSH/<kid of the other half>:<label>[,[<login>@]<host>[:<port>]]` |
| its other half, Ed25519 or P-384 | `ETSSSHsub:<kid of the ML-DSA key>` |

The seventh byte tells the kind. `<address>` is the optional rest of an ssh
address, `[login@]host[:port]`; the label takes no comma. The address is
readable without a login, like the whole description: the person's choice,
the window warns. Each kind is searched by its own prefix. The window
makes a pair as: the half (`ETSSSHsub:`), the ML-DSA key naming it, then
the half's link back (`keymgmt:gen` + `keymgmt:upd`). The person picks keys
for up to 8 HEM keys (a pair takes two), their public keys are read with one
`keymgmt:use:<kid>` token, and the window writes `chosen.toml` beside `config.toml` (the same
`url` / `[[key]]` shape) and sends `reload`. That token holds the scopes the
agent signs with, so the window then hands it over (`token`, `source` phone or
password): one approval chooses the keys and unlocks the agent; refused
(expired, keys fixed in `config.toml`), the agent stays locked. The choice travels in the file,
not on the control channel, which still carries only tokens. What
`config.toml` names wins; chosen keys count only with the address they were
picked from. An unreadable `chosen.toml` at start is logged and the agent
runs `unconfigured`.

The same list makes keys in the HEM (*New SSH key...*: Ed25519, or a
post-quantum pair), edits a key's label and address and deletes keys (a pair:
both keys); a key the agent serves is changed in `chosen.toml` too. The status
page asks the HEM, without a token, whether the served keys are still there,
marks those that are not and offers *Remove missing*.

## Security notes

- Socket / pipe accessible to the current user only. Windows: the pipe's
  access list is `D:P(A;;GA;;;SY)(A;;GA;;;<user SID>)`, remote clients
  refused; checked with .NET `GetAccessControl` (2026-11-21). Unix: 0600
  socket in a 0700 directory, created 0600 (umask 0177 around bind), removed
  on Ctrl-C, SIGTERM and SIGHUP.
- The log names keys, users and hosts: on Linux / macOS the file is 0600 and
  a directory it creates 0700. ssh-agent-lib's debug and trace records (every
  request, the `ssh-add -X` password and the data to sign among them) are
  dropped whatever `RUST_LOG` says (found on the Linux test, 2026-11-22).
- Agent forwarding (`ssh -A`) lets a remote host ask for signatures while the
  session lasts - document it; optional confirm-per-sign.
- The agent holds a session secret or a token in memory, never the password;
  zeroized on drop. The window holds a session secret only while unlocked
  *Until Lock* (above).
- Pageant: any process on the desktop can send the window a message; only
  a mapping owned by this user is answered (PuTTY's check).
- Every signature is in the HEM audit log.

## Code layout

```
src/agent.rs    HemAgent: the agent protocol answered from the HEM, lock / unlock,
                password or phone tokens (no platform code)
src/composite.rs  post-quantum keys (ssh-mldsa44-ed25519, ssh-mldsa87-p384) from two HEM keys
src/note.rs     the note shown on the phone, read from the data to sign
src/config.rs   config.toml
src/control.rs  the GUI's control channel: framing, requests, snapshots
src/listen.rs   transports: Windows named pipe (own listener with an access
                list, the caller's SID) / unix socket
src/pageant.rs  Windows: the Pageant window (WM_COPYDATA + file mapping)
                - listen.rs and pageant.rs hold the unsafe and #[cfg] code
src/app.rs      CLI: keys, pubkey, run, install, uninstall; logging
src/main.rs     hem-ssh-agent.exe (console)
src/bin/hem-ssh-agentw.rs   hem-ssh-agentw.exe (Windows, no console: run in the background)
tests/live.rs   end to end through the real transport and an agent client (HEM_URL)
tests/control.rs  the control channel through the real transport, offline
tests/pageant.rs  the Pageant window as PuTTY's client calls it, offline
gui/            the GUI (Go + Fyne): pages.go (window, tray menu), keys.go /
                keyedit.go (the HEM's SSH keys: list, new, edit, delete),
                descr.go (key descriptions, composite public keys), sync.go
                (keys gone from the HEM), phonewait.go (the phone's countdown),
                update.go (looking for a new version, when wanted)
gui/windows/    build.sh (zip), setup.sh + installer.nsi (setup.exe), install.ps1 / uninstall.ps1 (per user), icon
gui/linux/      build.sh + nfpm.yaml (.deb, .rpm), install.sh / uninstall.sh (~/.local, XDG autostart)
gui/macos/      build.sh + dmg.sh (.app in a .dmg, ad hoc signed; its window: dmg-background.*, dmg-layout.*), install.sh / uninstall.sh (LaunchAgent)
hem-sdk-rust/   submodule: the HEM SDK the agent uses
hem-sdk-go/     submodule: the HEM SDK the window uses
.github/workflows/  ci.yml (every push: ASCII check + build.yml with bundles uploaded),
                build.yml (linux, windows x amd64, arm64, macos arm64 - on
                runners of that kind: clippy, tests,
                gui vet/test, gui/<platform>/build.sh), release.yml (a v* tag:
                a draft release, Windows and macOS signed - docs/RELEASING.md)
```

Agent protocol: `ssh-agent-lib` main (`5553eaa`, MIT/Apache-2.0; framing,
messages, named pipe and unix socket listeners) with `ssh-key` 0.7, for the
post-quantum key type; back to a crates.io release once there is one. Messages not implemented in
`HemAgent` answer `FAILURE`, as the library does by default.

## Windows findings (prototype, 2026-11-21)

Tested against the HEM simulator with Windows OpenSSH 8.1p1 and Git for
Windows 2.56 (bundled OpenSSH 10.5p1):

- `ssh-add -L` / `-l` list the HEM key; `ssh.exe` logs in to a macOS sshd
  with it; a sign after the token expired minted a new token silently.
- `ssh-keygen -Y sign` (8.1) signs with the key from the agent; both 8.1 and
  10.5 verify the SSHSIG.
- Git commit signing works with
  `gpg.format=ssh`, `user.signingkey=<file with the public key line>`,
  `gpg.ssh.program=C:/Windows/System32/OpenSSH/ssh-keygen.exe`.
  Verifying (`git log --show-signature`) needs a newer `ssh-keygen`: 8.1
  rejects the `verify-time` option git passes; Git's bundled one works.
- Git's bundled `ssh.exe` (msys) does not use the named pipe (it reads
  `SSH_AUTH_SOCK`); for `git` over SSH set
  `core.sshCommand=C:/Windows/System32/OpenSSH/ssh.exe`.
- The Windows `ssh-agent` service must be stopped (it owns the same pipe);
  `run` fails with a clear message when the pipe is taken.
- Phone approval (encedo-authenticator 2.0.0-dev.19, Android, `uv=bio`):
  `ssh` to the macOS host waited for the approval (about 20 s) and logged in;
  a second `ssh` within the token lifetime did not ask the phone. A refusal
  on the phone (`denied`), or no answer in 60 s, makes the agent refuse the
  sign: `ssh` reports "agent refused operation" and is not logged in. The
  token's `actx` carried `uvm: bio`.

## Plan

1. Windows, development machine: CLI `pubkey` (authorized_keys line), then
   the agent on the OpenSSH named pipe `\\.\pipe\openssh-ssh-agent`; test with
   Windows `ssh.exe`, `git push`, commit signing. **Prototype done** (above);
   `git push` to a real remote not tried yet.
   Then: config file, start locked + `ssh-add -X`, phone approval, pipe
   access list - **done** (2026-11-21).
2. Windows: autostart at logon without a console window - **done**
   (2026-11-21): `hem-ssh-agentw.exe` (GUI subsystem, `run` only, log to
   `%LOCALAPPDATA%\hem-ssh-agent\agent.log`, moved to `.old` over 1 MB);
   `install [--start]` / `uninstall` set the `hem-ssh-agent` value under
   `HKCU\...\CurrentVersion\Run` (per user, no administrator rights - a
   Task Scheduler logon trigger usually needs them) and warn when the
   Windows OpenSSH agent service can run. A second instance exits with a
   log line (pipe taken).
3. The GUI, control channel, "remember the password", the window starting
   the agent and at logon, packaging per platform, Pageant - **done**
   (2026-11-22; Pageant stays off beside a running Pageant).
4. Linux: unix socket (`SSH_AUTH_SOCK`), then macOS. macOS checked
   2026-11-22 (CLI, ssh, SSHSIG, git signing, the GUI's live test).
5. Post-quantum keys, both hybrid types of OpenSSH 10.7 - **done**
   (`ssh-mldsa44-ed25519` 2026-12-16, `ssh-mldsa87-p384` 2026-12-28).
6. Releases: `release.yml`, Windows signed through Azure Artifact Signing,
   macOS Developer ID signed and notarized, a `.deb` for Linux - v0.1.0
   released unsigned (2026-12-17); the signing jobs wait for the
   certificates.
7. Confirm-per-sign.

## Open

- Pageant beside a running Pageant: forward the other keys to it, or the
  named pipe (`\\.\pipe\pageant.<user>.<hash>`) - not done.
- The control address in `config.toml` must also be given to the window
  (`-control`): the window does not read the agent's file.
