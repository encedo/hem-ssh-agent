# hem-ssh-agent GUI

The tray window for hem-ssh-agent: Go + [Fyne](https://fyne.io), built on
encedo-wg-hsm's GUI (MIT, same author: the tray, the single-instance
doorbell, the pipe dial, the Encedo theme, the Linux tray and scale checks).
A separate process; the agent (Rust, `../src`) stays headless and is driven
over its control channel (`../src/control.rs`, `../docs/DESIGN.md`).

What it does:

- Starts the agent when it is not running (beside the window:
  `hem-ssh-agentw.exe` on Windows, `hem-ssh-agent` on unix, else from PATH),
  detached; `-no-start` turns that off, `-config` is passed on.
- The tray menu: the agent's state (locked, ready until when and where the
  token came from, waiting for the phone, not running), one action that
  follows it - *Start the agent*, *Set up...*, *Use password...* (while the
  phone is asked), *Lock*, *Unlock* - then *Open window* and *Quit* (on macOS
  it stops the agent too, and the app has no Dock icon: tray icon there, agent
  running). Everything else is in the window.
- The window keeps one size; its footer says what went wrong in words, on
  one line (the raw error goes to stderr):
  - **Status**: the HEM, the keys the agent serves (each with a Copy menu;
    a key gone from the HEM is marked, *Remove missing* takes it out), whether
    ssh uses the agent (the `IdentityAgent` line to copy if not). At the
    bottom: Settings and About (version, commit with a link to the project, maker) as icons on the left;
    Close, *Keys...*, Lock / Unlock on the right.
  - **Keys...**: the HEM's SSH keys (Ed25519 and post-quantum
    `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384` pairs, found by their descriptions, `descr.go`),
    found without a login when the HEM allows it. Tick up to 8 HEM keys (a pair
    counts 2) and *Use*. The public keys are read with one token, written to
    `chosen.toml` beside `config.toml`, the agent reloads it and takes that
    token, so one approval chooses and unlocks. Each key's menu copies the
    public key, the git signer line, the fingerprint and the ssh command of its address, saves
    `~/.ssh/<label>.pub`, and edits or deletes the key. *New SSH key...* makes
    one: label, type, optional address.
  - **Unlock** (here and in the tray menu) has no page: with a paired phone the
    phone is asked at once, without one the password, in a modal over the
    window. For how long is set in Settings.
  - **The HEM password** is typed in one place, a modal over the page that
    needs it: it says what for and which HEM. With a paired phone the phone is
    asked first; *Use password* there opens the modal. *Test phone* always
    takes the password.
  - **New SSH key**, **Edit**, **Delete**: one *Approve*. With a paired phone the
    phone is asked (that window has *Use password* and *Cancel*), without one
    the password, in a modal.
  - **Settings**: the HEM's address, how tokens are approved (password,
    phone, phone or password), how long an unlock lasts, appearance,
    start at login (macOS), new versions, *Test phone*, *Show log*.
- **New versions** (`update.go`, as Encedo Bridge's): off until turned on, in
  Settings or by the one question when the person first opens a window that is
  set up. Then once a day the newest published release is read from GitHub's
  redirect; only digits and dots of it are used. A newer one is said at the tray
  icon and linked on the status page and in About. Nothing is downloaded.
- While the phone is asked - for the agent (a sign, *Unlock*) or for
  the window (the keys flow) - a modal counts down the time left, with Cancel
  (and *Use password* where the password is allowed); it closes when the phone
  answers. Every request carries a note the phone shows ("SSH Agent ·
  delete key · laptop · Macmini").
- Says when the phone is asked to approve a token and how that ended:
  approved (and until when), refused, no answer. On macOS in a bubble under
  the tray icon (`bubble_darwin.m`: the system refuses notifications of an
  app without a Developer ID signature), elsewhere as a notification.
- Password login: the window logs in to the HEM itself (check-in first, then
  a token for every key the agent serves) and hands the agent only the token.
  The session secret is dropped at once; only *Until Lock* keeps it in this
  window and hands over a fresh token before each expires, until Lock,
  `ssh-add -x` or Quit.
- `auth = "remote+password"`: the phone first; *Use password...* stops asking
  the phone and asks for the password - the waiting `ssh` / `git` sign takes
  the token it hands over; closing the window ends that sign unsigned.
- Without a tray (GNOME without an extension) the window stays open and
  closing it quits; a tray host that registers later (a login autostart
  racing the desktop) still gets the icon - asked for two minutes.
- Windows without a working OpenGL 2.1 (a virtual machine without 3D
  acceleration or with a broken 3D driver, some remote desktops): Fyne cannot
  open a window, so the window checks before it starts (a hidden window and
  one shader program, as Fyne makes them) and then never opens one - the tray
  menu works, *Unlock* and *Use password...* say to use `ssh-add -X` in a
  terminal instead.

Flags: `-control`, `-config`, `-no-start`, `-theme system|dark|light` (default: Settings → Appearance), `-version`.

Linux (tested on Ubuntu 24.04 GNOME, Wayland session):

- The window runs on X11 - XWayland under Wayland - whenever `DISPLAY` is
  set (`FYNE_PLATFORM=x11`, as Fyne itself does on GNOME). On native Wayland
  (`FYNE_PLATFORM=wayland`, or a session without XWayland) a window cannot
  centre or raise itself without an xdg-activation token, which a tray click
  does not carry: it may open behind other windows, anywhere
  (GNOME: `gsettings set org.gnome.mutter center-new-windows true` at least
  centres it). The display-scale correction (`scale_linux.go`) is skipped
  there: the compositor scales.
- With GNOME's *Do Not Disturb* on, the phone-approval notification is not
  shown as a banner: the request is in the tray menu (*Waiting for the
  phone*), in the window and in the notification list.

## Build

Needs Go (1.26.5 or later) and a C compiler for cgo (Fyne uses OpenGL):
on Windows the MinGW-w64 gcc; Linux also the GL, X11 and Wayland headers -
GLFW builds both backends into one binary and picks one at run time
(Debian/Ubuntu: `libgl1-mesa-dev xorg-dev libxxf86vm-dev libwayland-dev
libxkbcommon-dev wayland-protocols`, the list CI installs; without the
Wayland ones: `wayland-client-core.h: No such file`). `-tags migrated_fynedo` tells Fyne every UI
call from another goroutine goes through `fyne.Do` (`FyneApp.toml` says the
same to `fyne package`).

```bash
git submodule update --init          # hem-sdk-go and hem-sdk-rust, in the root
cd gui
go build -trimpath -tags migrated_fynedo -ldflags "-H=windowsgui" -o ../target/gui/hem-ssh-agent-gui.exe .   # Windows
go build -trimpath -tags migrated_fynedo -o ../target/gui/hem-ssh-agent-gui .                                # Linux, macOS
go test -tags migrated_fynedo .                                 # offline
HEM_CONTROL=<control address> HEM_PASSWORD=... go test -tags migrated_fynedo -run LiveUnlock -v .   # an agent in password mode
HEM_URL=https://... HEM_PASSWORD=... go test -tags migrated_fynedo -run 'LiveKeys|LiveCopy|LiveEdit' -v .   # a HEM kept for tests
README_SHOTS=../docs/screenshots go test -tags migrated_fynedo -run TestReadmeShots .   # the README's pictures
```

`version` in `ipc.go` must equal the agent's build (`Build::current` in
`../src/control.rs`, the crate version plus `HEM_SSH_AGENT_COMMIT` when
stamped): the agent refuses a token from a window of another build. The
bundle scripts stamp both with `<version>+<commit>`.

## Packaging

`windows/`, `linux/`, `macos/`: `build.sh` builds both halves stamped
alike and puts the packages in `../target/dist/`: macOS a `.dmg`
(`macos/dmg.sh`), Linux a `.deb` and a `.rpm` (`linux/nfpm.yaml`), Windows a
`.zip` of the programs, from which `windows/setup.sh` makes the `-setup.exe`
(`windows/installer.nsi`; needs NSIS, on any system). The folder of the same
name beside them has the `install` / `uninstall` scripts, per user, autostart
at logon included (`--no-autostart` on unix).
The icon is encedo-wg-hsm's ring with a key in place of the dot: `icon.svg`;
`icon.png` (1024 px) and `windows/icon.ico` are made from it.
The macOS menu bar has a key alone (`tray-key.svg`), struck through while
locked or without an agent (`tray-locked.svg`).
