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

Status: early (0.4). Ed25519 and both post-quantum key types work end to end
against OpenSSH 10.7, `ssh-mldsa44-ed25519` against 10.6 too. Design:
[docs/DESIGN.md](docs/DESIGN.md); post-quantum analysis:
[docs/PQC-ANALYSIS.md](docs/PQC-ANALYSIS.md).

## Try it without hardware

A virtual HEM is free: register one at
[playground.ence.do](https://playground.ence.do) and you get
`https://<prefix>.playground.ence.do`, with real cryptography, post-quantum
included. Personalise it in the
[Manager](https://manager.playground.ence.do), then give its address to the
agent. Its keys are in a database on a shared server, not in a secure element,
so use it to try things out and never for a real server. The hardware:
[encedo.com](https://encedo.com).

## Install

Releases ([docs/RELEASING.md](docs/RELEASING.md)) carry, for Linux and Windows
on amd64 and arm64 and for macOS on Apple silicon:

- `hem-ssh-agent-<version>-...`: the agent and the window, as a `.dmg`
  (macOS 15 or later), a `-setup.exe` (Windows), a `.deb` and a `.rpm` (Linux);
- `hem-ssh-agent-cli-...`: the command line alone (`.tar.gz`, `.zip`).

Release builds are code-signed on Windows (publisher RKV) and signed and
notarized on macOS. Each push also builds the same files as GitHub Actions
artifacts (kept 7 days); those are not signed. The window starts the agent.

- **macOS:** open the `.dmg` and drag **HEM SSH agent** to Applications. The
  first time, macOS asks whether to open an app from the Internet: Open. Start
  at login: Settings. To remove it, quit it and move it to the Bin.
- **Windows:** run the `-setup.exe`. It installs for the current user, with no
  administrator rights (`%LOCALAPPDATA%\Programs\hem-ssh-agent`, Start menu,
  start at logon). To remove it: Settings, Apps.
- **Linux:** `sudo apt install ./hem-ssh-agent-*.deb` or
  `sudo dnf install ./hem-ssh-agent-*.rpm`: the programs and the menu entry for
  everybody; nothing starts at logon.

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
in `~/.ssh/config`, `IdentityAgent ~/.hem-ssh-agent/hem-ssh-agent.sock` on
macOS and `IdentityAgent ${XDG_RUNTIME_DIR}/hem-ssh-agent.sock` on Linux
(without `XDG_RUNTIME_DIR`, the same path as on macOS). On Windows the agent
answers on the OpenSSH pipe.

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

**New versions**: the window can ask GitHub once a day for the latest release
and say when there is a newer one; you download and install it yourself. It is
off until you turn it on (the window asks once), since GitHub then sees your IP
address.

## Everyday use

In the key's menu, **Save to ~/.ssh** puts the public half there, here
`laptop.pub`. OpenSSH takes that file wherever it asks for a key; the private
half stays in the HEM.

**Let a server know the key, then log in:**

```bash
ssh-copy-id -f -i ~/.ssh/laptop.pub me@server.example.com
ssh me@server.example.com
```

`scp`, `rsync`, `sftp` and VS Code Remote go through `ssh`, so they work the
same way.

**git over SSH:** add the public key to your account on GitHub or another
server, then clone as usual. Use an Ed25519 key where post-quantum keys are not
accepted yet.

```bash
git clone git@github.com:me/project.git
```

**Sign every commit:**

```bash
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/laptop.pub
git config --global commit.gpgsign true
```

To check signatures locally, put the key's `allowed_signers` line (**Copy as git
signer** in its menu) in a file:

```bash
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
git log --show-signature -1
```

**Sign a file, and check it:**

```bash
ssh-keygen -Y sign -n file -f ~/.ssh/laptop.pub release.tar.gz
ssh-keygen -Y verify -f ~/.ssh/allowed_signers -I me@example.com -n file \
  -s release.tar.gz.sig < release.tar.gz
```

**One key for one server,** in `~/.ssh/config`:

```
Host work
    HostName server.example.com
    User me
    IdentityFile ~/.ssh/laptop.pub
    IdentitiesOnly yes
```

**Through a jump host.** Both logins are signed on your computer, and nothing is
forwarded to the host in between:

```bash
ssh -J me@bastion.example.com me@inside.example.com
```

**Leaving the desk:** *Lock* in the tray menu, or `hem-ssh-agent lock`. The next
signature needs your approval again.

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

hem-ssh-agent keys   --url https://my.ence.do              # the HEM's SSH keys
hem-ssh-agent new    --url https://my.ence.do              # make a key inside the HEM: asks for the details
hem-ssh-agent pubkey --url https://my.ence.do --kid <kid>  # a key's line for authorized_keys
hem-ssh-agent run                                          # serve (the window does this)
hem-ssh-agent run --login                                  # the same, unlocked with the password now
hem-ssh-agent lock                                         # lock the running agent
```

`--url` may be left out when the window or `config.toml` already names the HEM.
In a script, `new` takes everything as arguments and prints only the public key
on standard output. The approval is still needed: the phone, or the HEM
password (asked for, or in `HEM_PASSWORD`).

```bash
hem-ssh-agent new --label laptop --type ssh-mldsa44-ed25519 --address git@example.com
```

On macOS the installed program is
`/Applications/HEM SSH agent.app/Contents/MacOS/hem-ssh-agent`. Quit the window
before `run`: it runs the same agent, at the same address.
`run` serves the keys chosen in the window, or those in `config.toml` (below),
until Ctrl+C.

Point `ssh-add` at the agent with `SSH_AUTH_SOCK` (the `IdentityAgent` path
above; not needed on Windows), then:

```bash
ssh-add -L    # the keys served
ssh-add -X    # unlock: the HEM password (not when only the phone approves)
ssh-add -x    # lock, as `hem-ssh-agent lock`; ssh-add asks for a password, anything will do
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

[[key]]                # a key to serve; `new` prints this section
kid    = "<kid>"
pubkey = "ssh-ed25519 AAAA... label"
```

The `[[key]]` sections say which of the HEM's keys ssh may use, up to eight (a
post-quantum key counts as two). They are needed only without the window, where
the same choice is made by ticking keys. The public key is there so that the
agent can list its keys without asking for an approval. A post-quantum key's
second half is found in the HEM; a HEM that lists no keys without a login needs
it named too, `kid2 = "<kid2>"` (`hem-ssh-agent keys` shows it).

On Windows with Git, use the system OpenSSH rather than Git's bundled one:

```
git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe
git config --global gpg.format ssh
git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe
```

Built on [hem-sdk-rust](https://github.com/encedo/hem-sdk-rust) (the agent) and
[hem-sdk-go](https://github.com/encedo/hem-sdk-go) (the window).

## Security

Found a hole? See [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE).
