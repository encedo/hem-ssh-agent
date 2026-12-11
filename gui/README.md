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
- Shows the agent's state in the tray menu: locked, ready (until when, and
  where the token came from: the phone, the password, the password renewed or
  kept until Lock), waiting for the phone; or that the agent is not running
  (*Start the agent*). One item follows the state: *Lock* while there is
  something to lock (a token, a wait for the phone - it cancels it, a kept or
  remembered secret), otherwise *Unlock...* when that does something; *Show*
  opens the window at any time. The window keeps one size; what went wrong is
  said in words (the raw error goes to stderr).
- Notifies when the phone is asked to approve a token (with the note it
  shows) and how that ended: approved, refused, no answer.
- Password mode: *Unlock...* (in the tray) opens the window, whose *Unlock
  with password* asks for the HEM password, logs in to the HEM
  itself (check-in first, then a token for every key the agent serves) and
  hands the agent only the token. By default the session secret is dropped at
  once; the remember choice (15 minutes, 1 hour, 4 hours, or until Lock; the
  last choice is kept) keeps it in this window and hands over a fresh token
  before each expires, until the time is up, Lock, `ssh-add -x` or Quit. When
  the time is up the last token runs out and the agent asks again (the
  phone, or the password).
- `auth = "remote+password"`: the phone first; while it is asked the tray
  menu offers *Use password...*, which stops asking the phone and opens the
  Unlock window - the waiting `ssh` / `git` sign takes the token it hands
  over; closing the window ends that sign unsigned. *Unlock...* also works
  beforehand, while there is no token.
- Remote modes: *Unlock by phone* asks the phone for a token now, so the next
  `ssh` does not wait for it.
- The HEM's address is always shown; greyed out when `config.toml` names it.
  When the configuration names no keys, *Choose keys...* searches the HEM
  for its SSH keys (Ed25519, description starting with `ETSSSH`; without a
  login when the HEM allows it, otherwise with the password typed or the
  phone), lets the person pick up to 8, reads their public keys and writes
  `chosen.toml` beside `config.toml`, then has the agent `reload` and hands it
  the token that read the public keys, so the agent is unlocked by the same
  approval. Not set up
  yet, the tray offers *Choose keys...*. The phone prompts from this window
  carry no note (hem-sdk-go's remote login takes none yet).
- *Lock* or *Unlock...*, *Show*, *Show log*, *Quit*. Without a tray (GNOME without an
  extension) the window stays open and closing it quits; a tray host that
  registers later (a login autostart racing the desktop) still gets the
  icon - asked for two minutes.
- Windows without a working OpenGL 2.1 (a virtual machine without 3D
  acceleration or with a broken 3D driver, some remote desktops): Fyne cannot
  open a window, so the window checks before it starts (a hidden window and
  one shader program, as Fyne makes them) and then never opens one - the tray
  menu works, *Unlock...* and *Use password...* say to use `ssh-add -X` in a
  terminal instead.

Flags: `-control`, `-config`, `-no-start`, `-theme system|dark|light` (default: Settings → Appearance), `-version`.

Linux (tested on Ubuntu 24.04 GNOME, Wayland session):

- The window runs on X11 - XWayland under Wayland - whenever `DISPLAY` is
  set (`FYNE_PLATFORM=x11`, as Fyne itself does on GNOME). On native Wayland
  (`FYNE_PLATFORM=wayland`, or a session without XWayland) a window cannot
  centre or raise itself without an xdg-activation token, which a tray click
  does not carry: *Unlock...* may open behind other windows, anywhere
  (GNOME: `gsettings set org.gnome.mutter center-new-windows true` at least
  centres it). The display-scale correction (`scale_linux.go`) is skipped
  there: the compositor scales.
- With GNOME's *Do Not Disturb* on, the phone-approval notification is not
  shown as a banner: the request is in the tray menu (*Waiting for a phone*)
  and in the notification list.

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
go test .                                                       # offline
HEM_CONTROL=<control address> HEM_PASSWORD=... go test -run Live -v .   # against an agent in password mode
```

`version` in `ipc.go` must equal the agent's build (`Build::current` in
`../src/control.rs`, the crate version plus `HEM_SSH_AGENT_COMMIT` when
stamped): the agent refuses a token from a window of another build. The
bundle scripts stamp both with `<version>+<commit>`.

## Packaging

`windows/`, `linux/`, `macos/`: `build.sh` builds both halves stamped
alike and the bundle in `../target/dist/`; `install` / `uninstall`
scripts per user, autostart at logon included (`--no-autostart` on unix).
The icons come from encedo-wg-hsm (`icon.svg`, `icon.png`,
`windows/icon.ico`).
