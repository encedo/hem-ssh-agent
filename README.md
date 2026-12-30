# hem-ssh-agent

**Your SSH keys never touch your disk. Not once.**
**Post-quantum SSH today: both hybrid key types of OpenSSH 10.7.**

An SSH agent whose private keys are born inside an [Encedo HEM](https://encedo.com)
hardware module and never leave it. Not to the disk, not to RAM, not to a
backup. `ssh`, `git` and PuTTY use them exactly as they use any other agent.
Each signature is made inside the device, after your phone or your HEM password
says yes.

<p align="center">
  <img src="docs/screenshots/status.png" width="32%" alt="Ready: an Ed25519 key and two post-quantum keys served">
  <img src="docs/screenshots/new-key.png" width="32%" alt="A new ssh-mldsa87-p384 key, made inside the HEM">
  <img src="docs/screenshots/phone.png" width="32%" alt="ssh waits while the phone is asked">
</p>

- **Hardware-held keys.** Keys are generated in the HEM and are
  non-exportable. Malware on your laptop can't copy them, and a stolen disk
  holds no keys.
- **Post-quantum, hybrid, both OpenSSH types.** `ssh-mldsa44-ed25519`
  (OpenSSH 10.6 and later) pairs ML-DSA-44 with Ed25519; `ssh-mldsa87-p384`
  (OpenSSH 10.7 and later) pairs ML-DSA-87 with ECDSA P-384. ML-DSA is
  FIPS 204, and both halves live inside the HEM. OpenSSH accepts the login only
  when both signatures verify, so an attacker has to break both.
- **Approve on your phone.** Encedo Authenticator shows what is being signed,
  for example *SSH Agent · ssh login as chris · laptop · Macmini*, and asks for
  your fingerprint. Or unlock with the HEM password for a while.
- **Nothing new to learn.** OpenSSH, `git` commit signing, PuTTY / plink /
  WinSCP (Pageant) work unchanged, on Linux and Windows (amd64 and arm64)
  and macOS (Apple silicon).
- **No key material in config files.** The agent's files hold the HEM address,
  key ids and public keys only.

Status: early (0.3). Ed25519 and both post-quantum key types work end to end
against OpenSSH 10.7, `ssh-mldsa44-ed25519` against 10.6 too. Linux packaging is being tested. Design:
[docs/DESIGN.md](docs/DESIGN.md); post-quantum analysis:
[docs/PQC-ANALYSIS.md](docs/PQC-ANALYSIS.md).

## Install

Releases ([docs/RELEASING.md](docs/RELEASING.md)) carry, for Linux and Windows
on amd64 and arm64 and for macOS on Apple silicon:

- `hem-ssh-agent-<version>-<os>-<arch>`: the agent, the window and an
  installer (`.tar.gz`, `.zip`);
- `hem-ssh-agent_<version>_<arch>.deb` for Debian and Ubuntu;
- `hem-ssh-agent-cli-...`: the command line alone.

Each push also builds them as GitHub Actions artifacts (kept 7 days). Release
builds are code-signed on Windows and signed and notarized on macOS, once the
certificates are configured (docs/RELEASING.md); until then they go out
marked `-unsigned` (Windows) or ad hoc signed (macOS). The installers
work for the current user, with no administrator or root rights, and start the
window at logon. The window starts the agent.

- **Windows:** `install.ps1` (`%LOCALAPPDATA%\Programs\hem-ssh-agent`, Start
  menu, start at logon); `uninstall.ps1`.
- **Linux:** `install.sh` from the `.tar.gz` (`~/.local`, menu entry, start
  at logon); `uninstall.sh`. Or `sudo apt install ./hem-ssh-agent_*.deb`:
  everybody gets the programs and the menu entry, and nothing starts at logon.
- **macOS:** `install.sh` (`~/Applications`, LaunchAgent); `uninstall.sh`.

## Use it

Open the window and give it the HEM's address. Then open **Keys...**:

- **New SSH key...** makes a key inside the HEM. The type is `ssh-ed25519`,
  or post-quantum `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384`. The address field is optional
  (`login@host:port`). **Approve** asks your phone when one is paired with the
  HEM, otherwise the HEM password.
- Tick the keys ssh and git may use, then **Use**.
- Each key's menu copies the public key (for `authorized_keys`, GitHub or a
  server), the git `allowed_signers` line, the fingerprint or the ssh command,
  and saves the key to `~/.ssh`. It also edits the key's label and address, or
  deletes the key.

The status page shows the line ssh needs if it is not yet pointed at the agent:
`IdentityAgent ~/.hem-ssh-agent/hem-ssh-agent.sock` in `~/.ssh/config`
(Linux, macOS). On Windows the agent answers on the OpenSSH pipe.

**Unlock**, in the tray menu or the window, does the same ahead of time, so that
the next `ssh` does not wait. When `ssh` itself has to wait for the phone, the
tray says so. On macOS the menu bar shows a key, struck through while a sign
would have to be approved first, and **Quit** stops the agent with the window.

How the HEM approves is set in **Settings**:

- **Phone**: every new token is approved in Encedo Authenticator.
- **Password**: unlock with the HEM password.
- **Phone, or the password**: the phone first, the password when the phone is
  not at hand.

**Unlock for** says how long one unlock signs, from 5 minutes to 12 hours. The
phone is asked for the same time and may choose another; its answer decides.
**Until Lock** (with the password) keeps the password-derived session in the
window, which renews the token until **Lock**.

### Post-quantum keys

OpenSSH 10.7 has two hybrid key types and the agent supports both:

| Type | The two HEM keys | OpenSSH, client and server |
|---|---|---|
| `ssh-mldsa44-ed25519` | ML-DSA-44 and Ed25519 | 10.6 or later |
| `ssh-mldsa87-p384` (the stronger) | ML-DSA-87 and ECDSA P-384 | 10.7 or later |

The two keys are made for each other and both sign every login. The
experimental `@openssh.com` name of 10.4 and 10.5 is not supported.

macOS ships OpenSSH 10.6 from 27.3.1 on, enough for `ssh-mldsa44-ed25519`. For
`ssh-mldsa87-p384` it needs a newer `ssh`, for example `brew install openssh`.

Older OpenSSH (Ubuntu 26.04 ships 10.2) skips post-quantum keys and uses the
Ed25519 ones.

### The HEM's SSH keys

The window finds them by their description:

| Key | Description |
|---|---|
| Ed25519 | `ETSSSH:<label>[,[<login>@]<host>[:<port>]]` |
| post-quantum, ML-DSA-44 or ML-DSA-87 | `ETSSSH/<kid of its other half>:<label>[,[<login>@]<host>[:<port>]]` |
| its other half, Ed25519 or P-384 | `ETSSSHsub:<kid of the ML-DSA key>` |

The HEM lists descriptions without a login, so an address there is visible to
anyone who can reach the HEM.

## Command line

```bash
git clone --recurse-submodules https://github.com/encedo/hem-ssh-agent
cd hem-ssh-agent && cargo build --release

hem-ssh-agent keys   --url https://my.ence.do                 # the HEM's SSH keys
hem-ssh-agent pubkey --url https://my.ence.do --kid <kid>      # an Ed25519 key's line
hem-ssh-agent pubkey --url https://my.ence.do --kid <kid> --kid2 <kid2>   # a post-quantum key's
hem-ssh-agent run                                              # serve (the window does this)
```

`config.toml` is optional. It lives in `%APPDATA%\hem-ssh-agent\` (Windows) or
`~/.config/hem-ssh-agent/` (Linux, macOS), and whatever it names wins over the
window's choice (`chosen.toml` beside it):

```toml
url  = "https://my.ence.do"   # https:// only
auth = "remote"        # "password" | "remote" | "remote+password"
uv   = "bio"           # remote: "bio" | "pin" | "none"
ttl  = 900             # token lifetime, seconds
approve_timeout = 90   # remote: seconds to wait for the phone
pageant = false        # Windows: also answer as Pageant (only while none runs)

[[key]]                # Ed25519
kid    = "<kid>"
pubkey = "ssh-ed25519 AAAA... label"

[[key]]                # post-quantum: the ML-DSA key and its other half
kid    = "<kid>"
kid2   = "<kid2>"
pubkey = "ssh-mldsa44-ed25519 AAAA... label"
```

On Windows with Git, use the system OpenSSH rather than Git's bundled one:

```
git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe
git config --global gpg.format ssh
git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe
```

Built on [hem-sdk-rust](https://github.com/encedo/hem-sdk-rust) (the agent) and
[hem-sdk-go](https://github.com/encedo/hem-sdk-go) (the window).

## Licence

MIT, see [LICENSE](LICENSE).
