# CLAUDE.md - hem-ssh-agent

Instructions for AI agents working in this repository. Design decisions:
[docs/DESIGN.md](docs/DESIGN.md) - read it first.

## What this is

An SSH agent whose private keys live in an Encedo HEM (a hardware security
module reached over HTTPS) and never leave it. `ssh`, `git` and PuTTY talk to it
as to any agent; each signature is made in the HEM after an approval on the
phone or with the HEM password. Key types: `ssh-ed25519`,
`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`. For Windows, Linux and macOS.

| Where | What |
|---|---|
| `src/agent.rs` | the agent protocol answered from the HEM: tokens, lock, signing |
| `src/composite.rs` | the post-quantum hybrid keys and signatures |
| `src/listen.rs`, `src/pageant.rs` | the transports: unix socket, Windows pipe, Pageant |
| `src/control.rs` | the channel the window drives the agent through |
| `src/app.rs`, `src/newkey.rs`, `src/config.rs` | the command line and the configuration |
| `gui/` | the tray icon and the window (Go + Fyne), a process of its own |
| `hem-sdk-rust/`, `hem-sdk-go/` | submodules: the HEM's API for the agent and the window |
| `docs/` | design, post-quantum analysis, releasing |

Text from a sign request (a user name, a namespace) comes from outside, from a
remote host when the agent is forwarded: never put it unfiltered into a shell,
a script or a log line (`gui/notify.go`).

## Ground rules

- **Everything that talks to the HEM lives in hem-sdk-rust** (submodule
  `hem-sdk-rust/`), not here. A missing SDK call is added there, following
  its own `CLAUDE.md`, committed there, and the moved submodule pointer is
  committed here. Never work around the SDK in this repo.
- **Never invent payloads or formats.** The SSH side: the agent protocol
  (draft-ietf-sshm-ssh-agent), RFC 4253 / RFC 8709 key and signature
  formats, OpenSSH PROTOCOL.sshsig. The HEM side: the firmware API reference
  (`encedo_firmware/docs/HEM_API_reference_1.3.x.md`) and hem-sdk-js.
- **Commits:** no `Co-Authored-By` or any other AI attribution trailer.
  Author `Krzysztof Rutecki <krzysztof@encedo.com>` (pass it with
  `-c user.name/-c user.email`; the global identity on the dev machine is a
  placeholder).
- **Push only on the owner's explicit go.** The owner usually pushes.
- Keep platform code in the transport layer; the rest builds and tests on
  Windows, Linux and macOS.

## Build and test

```bash
git submodule update --init
cargo build
cargo test                                   # offline
HEM_URL=https://<prefix>.playground.ence.do HEM_PASSWORD=... cargo test --test live
cargo clippy --all-targets -- -D warnings
```

Windows (GNU toolchain): `~/.cargo/bin` and `C:\mingw64\bin` must be on PATH.

GUI (`gui/`, Go + Fyne, cgo - see `gui/README.md`):

```bash
cd gui && go vet . && go build -trimpath -tags migrated_fynedo -ldflags "-H=windowsgui" -o ../target/gui/hem-ssh-agent-gui.exe .
go test .
# against a running agent in password mode (its control pipe / socket):
HEM_CONTROL=<control address> HEM_PASSWORD=... go test -run Live -v .
# bundles: gui/windows/build.sh, gui/linux/build.sh, gui/macos/build.sh -> target/dist/
```

On the Windows dev machine pass pipe names from PowerShell: Git Bash eats
the backslashes of `\\.\pipe\...` in arguments and environment variables.
Run `gofmt` on `gui/*.go` only: `hem-sdk-go` (a submodule in the root, beside
`hem-sdk-rust`) is another repository.

Pageant (`src/pageant.rs`, `tests/pageant.rs`): the test uses a window name
of its own; never stop, replace or start beside the developer's running
Pageant under its real name.

## Test device

A virtual HEM from [playground.ence.do](https://playground.ence.do): register a
prefix, personalise it, keep it for tests. The live test keys (descriptions
`hem-ssh-agent-test`, `hem-ssh-pqc-test*`, `hem-ssh-pqc87-test*`; the window's
"hem-ssh-agent-gui live PQC") are created on the first run and reused.

CI has one of its own (`.github/workflows/hem.yml`): every push to `main` and
nightly. The first run personalises it (`scripts/ci-init.mjs`, with
hem-sdk-js); a device registered anew needs nothing else.

`hem-sdk-rust` and `hem-sdk-go` are pushed before this repository: a commit
naming an unpushed submodule commit fails at checkout.

Test machines: Windows (the development machine), Linux in a VM on macOS,
macOS.
