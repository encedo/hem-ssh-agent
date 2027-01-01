// hem-ssh-agent-gui: the tray window for hem-ssh-agent.
//
// The agent (Rust, src/) holds no password and asks nobody anything; this
// window shows its state, tells the person when the phone is asking, and in
// password mode logs in to the HEM itself and hands the agent only a token.
// By default it keeps nothing: when the token expires new signs fail until it
// is unlocked again. "Remember the password" is the person's choice: the
// window then keeps the per-boot session secret made from the password and
// the HEM's spk (never the password; a HEM restart ends it)
// in memory and hands the agent a fresh token before each one expires, until
// Lock, an `ssh-add -x`, or Quit (docs/DESIGN.md, control channel).
//
// It also starts the agent when it is not running, so that logging on starts
// this window and the window starts the agent.
//
// Built on encedo-wg-hsm's gui (MIT, same author): Fyne, the tray, the
// single-instance doorbell, the pipe dial, the theme.
package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/driver/desktop"

	hem "github.com/encedo/hem-sdk-go"
)

const (
	appID       = "com.encedo.hem-ssh-agent"
	windowTitle = "HEM SSH agent"
	// prefRemember: the old check box (true = until Lock), read once when
	// prefKeepFor is not set yet.
	prefRemember = "remember"
	// prefKeepFor: untilLock when an unlock lasts until Lock, else 0 (older
	// windows also kept seconds here).
	prefKeepFor = "keep_for"
)

//go:embed icon.svg
var iconSVG []byte

// iconPNG: the window's own icon - a raster, since X11 window managers read
// _NET_WM_ICON, which stayed empty with the SVG (Vostro, 2026-11-24).
//
//go:embed icon.png
var iconPNG []byte

type ui struct {
	app  fyne.App
	desk desktop.App
	// menu: the one tray menu for the whole run - Fyne keeps the first one it
	// was given and renders it again when the tray registers, so only its
	// items change.
	menu *fyne.Menu
	// trayUp: a tray host shows the icon, so closing the window hides it;
	// without one closing the window quits (UI goroutine only).
	trayUp bool
	// win: made at the first present (build), never before - see present.
	win     fyne.Window
	control string
	// agentArgs start the agent (`run` and what it needs); nil: never start it.
	agentArgs []string

	mu      sync.Mutex
	last    Status // the latest snapshot
	seen    bool   // a snapshot has arrived on this connection
	down    string // why the agent cannot be reached, "" when it can
	started bool   // this window has tried to start the agent
	// startedAt: when, last; the agent needs a moment before it answers.
	startedAt time.Time

	// Unlocked until Lock: the client holding the session secret, and the
	// renewal timer. keep is nil unless the person chose it.
	keep      *hem.Client
	renewAt   int64
	timer     *time.Timer
	failing   bool
	handOver  sync.Mutex // a token hand-over and Lock never interleave
	replacing sync.Mutex // one replaceOrphan at a time
	// expiry draws the state again when the token runs out: the agent sends no
	// snapshot then (UI goroutine only).
	expiry *time.Timer

	// noGL: no OpenGL here (a virtual machine without 3D, some remote
	// desktops) - Fyne cannot open a window, so none is ever shown.
	noGL bool

	winState // the window's pages (pages.go)
	updates  // a newer version (update.go)
}

func main() {
	control := flag.String("control", defaultControl, "the agent's control channel (pipe or socket)")
	config := flag.String("config", "", "the agent's configuration file, passed on when this window starts the agent")
	noStart := flag.Bool("no-start", false, "never start the agent; only follow one that runs")
	themeFlag := flag.String("theme", "", "system, dark or light (default: the choice made in Settings)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if _, err := themeFor(*themeFlag); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	alignScaleWithDesktop()
	// Before Fyne starts: a window Fyne cannot create ends the whole process
	// (os.Exit in its driver), tray and all.
	noGL := !openGLAvailable()

	a := app.NewWithID(appID)
	name := *themeFlag
	if name == "" {
		name = a.Preferences().StringWithFallback(prefTheme, "system")
	}
	th, err := themeFor(name)
	if err != nil {
		th = encedoTheme{} // a stored value this build does not know
	}
	a.Settings().SetTheme(th)
	icon := fyne.NewStaticResource("icon.svg", iconSVG)
	a.SetIcon(icon)
	u := &ui{app: a, control: *control, noGL: noGL}
	if !*noStart {
		u.agentArgs = agentArgs(*config, *control)
	}

	if dir, err := instanceDir(); err == nil {
		ln, handedOver, err := claimInstance(dir)
		if handedOver {
			return // the running window shows itself
		}
		if err == nil {
			go serveInstance(ln, func() { fyne.Do(u.present) })
		}
	}

	desk, hasDesk := a.(desktop.App)
	if hasDesk {
		// Always before Run: Fyne starts its tray only there (a first tray
		// menu set later never shows, and Quit then crashes). A tray host that
		// registers later picks the icon up by itself (systray re-registers
		// with the watcher); trayAvailable only decides about the window.
		u.useTray(desk, icon)
	}
	if hasDesk && trayAvailable() {
		u.trayUp = true
	} else {
		u.present() // no tray: the window is the only way in
		if hasDesk {
			go u.waitForTray()
		}
	}
	if noGL {
		u.notify("No window", noWindowHelp)
	}
	bubbleClick = func() { u.open(pageStatus) }
	go u.follow()
	go u.watchVersion()
	if u.trayUp {
		a.Lifecycle().SetOnStarted(trayOnly)
	}
	a.Run()
	u.stopAgent()
}

const noWindowHelp = "This computer has no OpenGL (a virtual machine without 3D acceleration, " +
	"some remote desktops), so the window cannot open. The tray menu works; unlock with " +
	"ssh-add -X in a terminal (it asks for the HEM password)."

func (u *ui) useTray(desk desktop.App, icon fyne.Resource) {
	u.desk, u.appIcon = desk, icon
	u.renderMenu()
}

// waitForTray: a tray host that registers after this window started (a
// login autostart racing the desktop) shows the icon by itself; from then on
// closing the window hides it instead of quitting - asked every few seconds
// for two minutes. Until then the window is the way in.
func (u *ui) waitForTray() {
	for range 40 {
		time.Sleep(3 * time.Second)
		if trayAvailable() {
			fyne.Do(func() { u.trayUp = true })
			return
		}
	}
}

// agentArgs: `[--config FILE] run [--control ADDR]`; the control address
// only when it was given here, otherwise the agent's own default or file.
func agentArgs(config, control string) []string {
	var args []string
	if config != "" {
		if abs, err := filepath.Abs(config); err == nil {
			config = abs
		}
		args = append(args, "--config", config)
	}
	args = append(args, "run")
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "control" {
			args = append(args, "--control", control)
		}
	})
	return args
}

// keepsUntilLock: Settings' Unlock for is Until Lock (the old check box was
// just that).
func (u *ui) keepsUntilLock() bool {
	p := u.app.Preferences()
	if v := p.IntWithFallback(prefKeepFor, -2); v != -2 {
		return v == untilLock
	}
	return p.BoolWithFallback(prefRemember, false)
}

// do runs f on the UI goroutine; directly when there is no UI (the live test).
func (u *ui) do(f func()) {
	if u.app == nil {
		f()
		return
	}
	fyne.Do(f)
}

// follow keeps a watch on the agent, reconnecting while it is not running,
// and starts it the first time it is found not running.
func (u *ui) follow() {
	for {
		err := watch(context.Background(), u.control, func(s Status) { u.do(func() { u.apply(s) }) })
		msg := "the agent is not running"
		var ar *agentRefused
		if errors.As(err, &ar) && ar.kind == "build" {
			log.Printf("hem-ssh-agent-gui: watch: %v", err)
			if u.replaceOrphan() { // the app was updated (macOS)
				time.Sleep(time.Second)
				continue
			}
			msg = "the window and the agent are different versions - update both"
		} else if err != nil && !isDialError(err) {
			log.Printf("hem-ssh-agent-gui: watch: %v", err)
			msg = "the connection to the agent was lost"
		} else if u.agentArgs != nil {
			u.mu.Lock()
			first := !u.started
			u.started = true
			u.mu.Unlock()
			if first {
				u.startAgent()
			}
			u.mu.Lock()
			starting := time.Since(u.startedAt) < 5*time.Second
			u.mu.Unlock()
			if starting { // not down: not said, asked again soon
				time.Sleep(200 * time.Millisecond)
				continue
			}
		}
		u.do(func() { u.lost(msg) })
		time.Sleep(3 * time.Second)
	}
}

func isDialError(err error) bool {
	s := err.Error()
	return strings.Contains(s, "cannot find the file") || strings.Contains(s, "no such file") ||
		strings.Contains(s, "connection refused") || errors.Is(err, context.DeadlineExceeded)
}

// startAgent starts the agent detached; it outlives this window. An agent
// that stops at once (a bad configuration) says why in its log.
func (u *ui) startAgent() {
	u.mu.Lock()
	u.startedAt = time.Now()
	u.mu.Unlock()
	cmd, err := agentCommand(u.agentArgs)
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		log.Printf("hem-ssh-agent-gui: starting the agent: %v", err)
		u.do(func() {
			u.notify("The agent did not start", "The agent program could not be started - is it installed next to this window?")
		})
		return
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	go func() {
		select {
		case err := <-done:
			if err != nil {
				log.Printf("hem-ssh-agent-gui: the agent stopped: %v", err)
				u.do(func() { u.notify("The agent stopped", "It stopped at once - Show log says why.") })
			}
		case <-time.After(5 * time.Second):
		}
	}()
}

func (u *ui) onStartAgent() {
	if u.agentArgs == nil {
		return
	}
	go u.startAgent()
}

func (u *ui) lost(why string) {
	u.mu.Lock()
	changed := u.down != why
	u.down, u.seen = why, false
	u.mu.Unlock()
	if changed {
		u.renderMenu()
		u.renderWindow()
	}
}

// apply takes a snapshot and says what changed that a person should know.
func (u *ui) apply(s Status) {
	u.mu.Lock()
	prev, had := u.last, u.seen
	u.last, u.seen, u.down = s, true, ""
	u.mu.Unlock()

	remembering := u.keepUp(prev, had, s)
	if !had && s.ExpiresAt == 0 && !s.Kept && s.Pending == nil {
		go u.replaceOrphan() // nothing to lose: before a sign fails (macOS)
	}
	if had {
		switch {
		case s.Pending != nil && (prev.Pending == nil || prev.Pending.Since != s.Pending.Since):
			body := strings.TrimPrefix(s.Pending.Note, "SSH Agent · ") // the icon says who asks
			if s.Auth == "remote+password" {
				if runtime.GOOS == "darwin" {
					body += "\nNo phone at hand? Click here." // the bubble opens the window
				} else {
					body += "\nNo phone at hand: Use password in the tray menu."
				}
			}
			u.notifyFor("Approve on your phone", body, 0) // until the answer
		case s.Last != nil && (prev.Last == nil || *prev.Last != *s.Last):
			if last, waited := *s.Last, prev.Pending; last.Result == "no_route" {
				go func() {
					again := u.replaceOrphan()
					u.do(func() {
						if again {
							u.notify("Not signed - try again", last.Note+"\nThe agent was restarted to reach the HEM.")
							return
						}
						u.notifyResult(last, waited)
					})
				}()
			} else {
				u.notifyResult(last, waited)
			}
		case prev.State != "locked" && s.State == "locked" && s.Auth == "password" && !remembering:
			u.notify("Locked", "The token has expired or the agent was locked. Unlock to sign again.")
		}
	}
	if had && prev.Pending != nil && s.Pending == nil && (s.Last == nil || prev.Last != nil && *prev.Last == *s.Last) {
		hideBubble() // ended with nothing to say
	}
	u.watchExpiry(s.ExpiresAt)
	u.renderMenu()
	u.renderWindow()
}

// watchExpiry: one redraw just after the token's expiry (UI goroutine).
func (u *ui) watchExpiry(at int64) {
	if u.expiry != nil {
		u.expiry.Stop()
		u.expiry = nil
	}
	if at <= 0 {
		return
	}
	u.expiry = time.AfterFunc(max(0, time.Until(time.Unix(at, 0)))+time.Second, func() {
		u.do(func() {
			u.renderMenu()
			u.renderWindow()
		})
	})
}

// current: the snapshot as it stands now - a token past its expiry is gone
// (the agent sends no snapshot when it runs out).
func current(s Status) Status {
	if s.ExpiresAt > 0 && time.Now().Unix() >= s.ExpiresAt {
		s.ExpiresAt, s.Source = 0, ""
		if s.Auth == "password" && s.State == "ready" {
			s.State = "locked"
		}
	}
	return s
}

// keepUp keeps the agent unlocked while the password is remembered: a
// renewal before each token expires, at once after an expiry or an agent
// restart. A lock before the token ran out (ssh-add -x, another window) is
// taken as meant: the session secret is dropped. Reports whether it is still
// remembered.
func (u *ui) keepUp(prev Status, had bool, s Status) bool {
	if !u.remembering() {
		return false
	}
	if !passwordAllowed(s) {
		u.forget()
		return false
	}
	// No token: "locked" in password mode; with the phone first the state
	// stays "ready" (or "waiting": the phone is being asked) without one.
	switch {
	case s.ExpiresAt > 0 && s.State != "locked":
		u.scheduleRenew(s.ExpiresAt - renewMargin(renewedTTL))
	case s.State == "locked" || s.Auth == "remote+password":
		if had && prev.ExpiresAt > 0 && time.Now().Unix() < prev.ExpiresAt-5 {
			u.forget()
			u.notify("Locked", "The agent was locked; the remembered password is forgotten. Unlock to sign again.")
			return false
		}
		u.scheduleRenew(time.Now().Unix())
	}
	return true
}

// renewMargin: how long before the token's expiry a new one is handed over -
// a fifth of the lifetime, between 10 s and a minute.
func renewMargin(ttl int) int64 {
	m := int64(ttl / 5)
	return max(10, min(60, m))
}

func (u *ui) remembering() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.keep != nil
}

func (u *ui) scheduleRenew(at int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.keep == nil || u.renewAt == at {
		return
	}
	u.renewAt = at
	if u.timer != nil {
		u.timer.Stop()
	}
	u.timer = time.AfterFunc(max(0, time.Until(time.Unix(at, 0))), u.renew)
}

// renew mints a token with the remembered key and hands it over. A failure
// says so once and tries again every 30 s; a HEM that wants the password
// again (another device, a restarted window) ends the remembering.
func (u *ui) renew() {
	u.mu.Lock()
	c, s := u.keep, u.last
	u.mu.Unlock()
	s.TTL = renewedTTL
	if c == nil {
		return
	}
	_, err := u.handOverToken(c, s, nil)
	var he *hem.HemError
	switch {
	case err == nil:
		u.mu.Lock()
		u.failing = false
		u.mu.Unlock()
	case errors.As(err, &he) && he.Code == "auth_password_required":
		u.forget()
		u.do(func() {
			u.notify("Unlock again", "The HEM needs the password again.")
			u.renderMenu()
			u.renderWindow()
		})
	case errors.Is(err, errForgotten):
	default:
		u.mu.Lock()
		first := !u.failing
		u.failing = true
		if u.keep == c {
			u.renewAt = 0
			u.timer = time.AfterFunc(30*time.Second, u.renew)
		}
		u.mu.Unlock()
		if first {
			msg := humanError(err)
			u.do(func() { u.notify("Token not renewed", msg+"\nTrying again every 30 s.") })
		}
	}
}

// forget drops the remembered key and stops renewing.
func (u *ui) forget() {
	u.mu.Lock()
	c := u.keep
	u.keep, u.renewAt, u.failing = nil, 0, false
	if u.timer != nil {
		u.timer.Stop()
		u.timer = nil
	}
	u.mu.Unlock()
	if c != nil {
		c.ClearKeys()
	}
}

// phoneAnswer: what was approved, and until when - the lifetime is the
// phone's answer, not always the one asked for.
func (u *ui) phoneAnswer(l Last) string {
	s, _, _ := u.snapshot()
	if s.ExpiresAt == 0 {
		return l.Note
	}
	return l.Note + "\nSigning until " + time.Unix(s.ExpiresAt, 0).Format("15:04") + ", as chosen on the phone."
}

func (u *ui) notifyResult(l Last, waited *Pending) {
	// Failures always; a success only when the phone was asked, so a git
	// fetch with a live token does not raise a notification.
	switch {
	case l.Result == "unlocked":
		u.notify("Unlocked by phone", u.phoneAnswer(l))
	case l.Result == "signed":
		if waited != nil && !waited.Password {
			u.notify("Approved", u.phoneAnswer(l))
		}
	case l.Result == "denied":
		u.notify("Refused on the phone", l.Note)
	case l.Result == "timeout" && waited != nil && waited.Password:
		u.notify("No password given in time", l.Note)
	case l.Result == "timeout":
		u.notify("No answer from the phone", l.Note)
	case l.Result == "no_route":
		u.notify("Not signed", l.Note+"\n"+noRouteHelp)
	case l.Result == "locked":
		u.notify("Locked - not signed", l.Note+"\nUnlock from the tray icon.")
	default:
		u.notify("Not signed", l.Note)
	}
}

func (u *ui) notify(title, body string) { u.notifyFor(title, body, 8) }

// notifyFor: a bubble at the tray icon for secs seconds (0: until the next
// one or hideBubble) on macOS, elsewhere the system's notification.
func (u *ui) notifyFor(title, body string, secs float64) {
	if u.app == nil {
		return
	}
	if u.desk != nil && showBubble(title, body, secs) {
		return
	}
	title = windowTitle + ": " + title
	if runtime.GOOS == "windows" {
		title, body = scriptSafe(title), scriptSafe(body)
	}
	u.app.SendNotification(fyne.NewNotification(title, body))
}

func (u *ui) snapshot() (Status, bool, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return current(u.last), u.seen, u.down
}

func (u *ui) stateLine() string {
	s, seen, down := u.snapshot()
	switch {
	case down != "":
		return "Agent: " + down
	case !seen:
		return "Agent: connecting..."
	case s.State == "unconfigured" && s.URL == "":
		return "Not set up - enter the HEM's address and choose its keys"
	case s.State == "unconfigured":
		return "Not set up - choose the HEM's keys"
	case s.State == "waiting" && s.Pending != nil && s.Pending.Password:
		return "Waiting for the password"
	case s.State == "waiting":
		return "Waiting for the phone"
	case s.State == "locked":
		return "Locked"
	case s.ExpiresAt > 0 && u.remembering():
		// Renewed by this window: only the end of the remembering counts.
		return "Ready until Lock (password)"
	case s.ExpiresAt > 0:
		return "Ready until " + time.Unix(s.ExpiresAt, 0).Format("15:04") + u.tokenOrigin(s)
	case s.Kept:
		return "Ready - the password is kept until Lock"
	case u.remembering():
		return "Ready until Lock"
	case s.Auth == "remote" || s.Auth == "remote+password":
		return "Ready - the phone approves"
	default:
		return "Ready"
	}
}

// locked: the next sign has to be approved first, or cannot be made at all
// (no agent, no keys) - the tray's struck-through key.
func (u *ui) locked() bool {
	s, seen, down := u.snapshot()
	switch {
	case down != "" || !seen || s.State == "unconfigured" || s.State == "locked":
		return true
	case s.ExpiresAt > 0 || s.Kept || u.remembering():
		return false
	}
	return s.State == "waiting" || s.Auth == "remote" || s.Auth == "remote+password"
}

// tokenOrigin: where the token came from and what comes after it, for the
// state line.
func (u *ui) tokenOrigin(s Status) string {
	switch {
	case s.Kept:
		return " (password, kept until Lock)"
	case s.Source != "":
		return " (" + s.Source + ")"
	}
	return ""
}

// canLock: Lock does something now - a token, a wait for the phone or the
// password, a session secret the agent keeps, or a password this window
// remembers. In the phone modes the agent is "ready" without any of them.
func (u *ui) canLock(s Status, seen bool) bool {
	return seen && (s.ExpiresAt > 0 || s.Pending != nil || s.Kept || u.remembering())
}

// renewedTTL: the lifetime of each token while unlocked until Lock, seconds.
const renewedTTL = 900

// login gets a token of secs seconds for every key the agent serves and
// hands it over; the session secret is dropped at once and nothing here can
// mint another. With untilLock it is kept until Lock and the token renewed.
func (u *ui) login(s Status, pass []byte, secs int) (time.Time, error) {
	defer clear(pass)
	if s.URL == "" || len(s.Keys) == 0 {
		return time.Time{}, errors.New("the agent did not say which HEM or keys")
	}
	// No token cache: every renewal is a fresh token from the HEM.
	c := hem.NewClient(s.URL, hem.Config{DisableTokenCache: true})
	s.TTL = secs
	if secs == untilLock {
		s.TTL = renewedTTL
	}
	u.forget() // a new login replaces whatever was remembered
	exp, err := u.handOverToken(c, s, pass)
	if err != nil || secs != untilLock {
		c.ClearKeys()
		return exp, err
	}
	u.mu.Lock()
	u.keep = c
	u.mu.Unlock()
	u.scheduleRenew(exp.Unix() - renewMargin(s.TTL))
	return exp, nil
}

var errForgotten = errors.New("the remembered password was forgotten meanwhile")

// handOverToken: check-in, a token for the agent's keys (pass nil: from the
// remembered key), and the hand-over.
func (u *ui) handOverToken(c *hem.Client, s Status, pass []byte) (time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// Check-in first, it sets the HEM clock; a HEM behind an air gap works without it.
	_ = c.Checkin(ctx)
	var scopes []string
	for _, k := range s.Keys {
		scopes = append(scopes, "keymgmt:use:"+k.Kid)
		if k.Kid2 != "" {
			scopes = append(scopes, "keymgmt:use:"+k.Kid2)
		}
	}
	ttl := s.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	tok, err := c.AuthPasswordScopes(ctx, pass, scopes, ttl)
	if err != nil {
		return time.Time{}, err
	}
	u.handOver.Lock()
	defer u.handOver.Unlock()
	if pass == nil {
		// A renewal: not after a Lock that came in meanwhile.
		u.mu.Lock()
		still := u.keep == c
		u.mu.Unlock()
		if !still {
			return time.Time{}, errForgotten
		}
	}
	if _, err := ask(ctx, u.control, Request{Op: "token", Build: currentBuild(), Token: tok}); err != nil {
		return time.Time{}, fmt.Errorf("handing the token to the agent: %w", err)
	}
	return hem.TokenExpiry(tok), nil
}

// onUsePassword: the phone is not at hand. The agent stops asking it (the
// request is withdrawn) and the waiting sign takes the token this window
// hands over after Unlock.
func (u *ui) onUsePassword() {
	if s, _, _ := u.snapshot(); s.Pending != nil {
		u.waitDismissed = s.Pending.Since // no countdown under the password
	}
	u.unlockByPassword()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := ask(ctx, u.control, Request{Op: "use_password"}); err != nil {
			msg := humanError(err)
			u.do(func() { u.notify("The phone is still asked", msg) })
		}
	}()
}

// onLock locks the agent and forgets a remembered password.
func (u *ui) onLock() {
	go func() {
		u.handOver.Lock()
		defer u.handOver.Unlock()
		u.forget()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := ask(ctx, u.control, Request{Op: "lock"}); err != nil {
			msg := humanError(err)
			u.do(func() { u.notify("Not locked", msg) })
		}
		u.do(func() {
			u.renderMenu()
			u.renderWindow()
		})
	}()
}

func (u *ui) onLog() {
	p := filepath.ToSlash(agentLog())
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if err := u.app.OpenURL(&url.URL{Scheme: "file", Path: p}); err != nil {
		u.notify("Log", agentLog())
	}
}
