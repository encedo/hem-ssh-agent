package main

// The window and the tray menu. The tray menu says the state, offers the one
// action it calls for, Open window and Quit. The window is one fixed-size
// window whose content is one page at a time, each with one job: Status,
// Unlock, Sign in (to list keys), SSH keys, New SSH key, Key created, Edit,
// Delete, the first-run setup, Settings and Test phone.
//
// The pages are drawn again from the state on every change (renderWindow);
// the fields a person types into (password, address, key name) are made once
// and kept, so a redraw never loses what was typed.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"fyne.io/fyne/v2/canvas"
	"image/color"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"golang.org/x/crypto/ssh"

	hem "github.com/encedo/hem-sdk-go"
)

// The window's one size (owner: constant width and height - a fixed-size
// window that has to grow puts its canvas out of step on Windows).
const winW, winH = 460, 520

// margin: between the window's edge and its content (on top of the window's
// own padding).
const margin = 12

type page int

const (
	pageStatus page = iota
	pageSignIn
	pageKeys
	pageNewKey
	pageCreated
	pageSetup
	pageSettings
	pageTestPhone
	pageEditKey
	pageDeleteKey
)

// winState: what the window shows and what is typed into it (UI goroutine).
type winState struct {
	page      page
	pass      *widget.Entry
	approval  *widget.Select // Settings: how tokens are approved (auth)
	lifetime  *widget.Select // Settings: how long an unlock lasts (ttl)
	look      *widget.Select // Appearance: System, Light, Dark
	atLogin   *widget.Check  // Settings: start at login (macOS so far)
	updateBox *widget.Check  // Settings: look for new versions
	// phones: whether a phone is paired with the HEM at phonesAddr, asked
	// when Settings opens.
	phones     pairing
	phonesAddr string
	phoneNames string // the paired phones, for the wait
	// sshUses: ssh -G names the agent for every host; sshKnown once asked.
	sshUses, sshKnown bool
	// missing: served keys the HEM no longer lists (sync.go), by kid;
	// checkedFor: the HEM and keys that was asked for.
	missing    map[string]bool
	checkedFor string
	// agentWait: the modal while the agent asks the phone (phonewait.go);
	// waitDismissed: the pending (its since) the person closed it for.
	agentWait     *phoneWait
	waitDismissed int64
	addr          *widget.Entry
	keyName       *widget.Entry
	keyAddr       *widget.Entry
	keyType       *widget.Select // the OpenSSH key type of a new key
	// message: the outcome of the last action on this page; cleared when the
	// page changes.
	message string
	busy    bool
	// passOK: the password modal's main button while it is open (passmodal.go).
	passOK func()
	// passHide closes it, passCancel is its Cancel; unlocking: it is Unlock's.
	passHide, passCancel func()
	unlocking            bool
	// appIcon: the application's; trayShown: the one in the tray now.
	appIcon, trayShown fyne.Resource

	// The keys flow: the HEM session, its SSH keys and the ones ticked.
	ks      *keySession
	ksAddr  string
	hemKeys []hemKey
	ticked  map[string]bool
	created *hemKey
	// target: the key Edit or Delete works on.
	target *hemKey
	// setup: the keys flow runs as the first-run setup (steps shown).
	setup bool
	// afterSignIn runs once the Sign in page has the password (nil: the phone).
	afterSignIn func(pass []byte)
	// useBtn: the keys page's main button, its count kept current as boxes
	// are ticked without drawing the page again.
	useBtn *widget.Button
}

// build makes the window. With a tray it is shown from the tray and hidden,
// not closed, so the application keeps running; without one (yet) it is the
// application (closeWindow).
func (u *ui) build() {
	u.win = u.app.NewWindow(windowTitle)
	u.win.SetIcon(fyne.NewStaticResource("icon.png", iconPNG))
	u.pass = widget.NewPasswordEntry()
	u.pass.OnSubmitted = func(string) { u.submit() }
	u.approval = widget.NewSelect(approvalLabels, func(string) {
		if u.page == pageSettings {
			u.offerLifetimes(u.lifetime, approvalName(u.approval.Selected), lifetimeSeconds(u.lifetime.Selected))
			u.renderWindow() // who decides the lifetime
		}
	})
	u.lifetime = widget.NewSelect(nil, nil)
	// OnChanged only after SetSelected (which calls it): a theme set here, on
	// a window not shown yet, crashes Fyne (it applies the theme to every
	// window, this one without its native window - macOS and Windows).
	u.look = widget.NewSelect(themeLabels, nil)
	u.look.SetSelected(themeLabel(u.app.Preferences().StringWithFallback(prefTheme, "system")))
	u.look.OnChanged = func(label string) {
		name := themeName(label)
		u.app.Preferences().SetString(prefTheme, name)
		if th, err := themeFor(name); err == nil {
			u.app.Settings().SetTheme(th)
		}
	}
	u.atLogin = widget.NewCheck("", nil)
	u.updateBox = widget.NewCheck("", nil)
	u.addr = widget.NewEntry()
	u.addr.SetPlaceHolder("https://")
	u.addr.OnSubmitted = func(string) { u.submit() }
	u.keyName = widget.NewEntry()
	u.keyName.SetPlaceHolder("e.g. laptop 2026")
	u.keyName.OnSubmitted = func(string) { u.submit() }
	u.keyAddr = widget.NewEntry()
	u.keyAddr.SetPlaceHolder("optional, e.g. git@example.com:22")
	u.keyAddr.OnSubmitted = func(string) { u.submit() }
	u.keyType = widget.NewSelect(keyTypes, nil)
	u.keyType.SetSelected("ssh-ed25519")
	u.ticked = map[string]bool{}
	u.win.SetFixedSize(true) // a small dialog: no maximise, no resize
	u.win.Resize(fyne.NewSize(winW, winH))
	u.win.SetCloseIntercept(u.closeWindow)
}

// present shows the window at the page that fits the state.
func (u *ui) present() {
	u.askDue = true
	u.open(u.homePage())
}

// open shows the window at page p.
func (u *ui) open(p page) {
	if u.noGL {
		u.notify("No window", noWindowHelp)
		return
	}
	first := u.win == nil
	if first {
		// Made only now: Fyne applies a settings change (any Fyne app's first
		// start touches its settings directory) to every window, and on
		// Windows a window that was never shown crashes it (setDarkMode on a
		// nil native window).
		u.build()
	}
	u.go2(p)
	if !first {
		u.centre()
	}
	u.win.Show()
	if first {
		u.centre()
	}
	u.win.RequestFocus()
	u.focus()
	if s, seen, _ := u.snapshot(); p == pageStatus && seen && s.Pending != nil && s.Pending.Password {
		u.askUnlock() // a sign waits for it
	}
}

// centre puts the window in the middle of the screen - otherwise left to the
// window manager. A no-op on native Wayland, where the window cannot place or
// raise itself (gui/README.md). With the display asleep or none connected Fyne
// finds no monitor and panics (from Encedo Bridge): the window then stays where
// it is. Never before the first Show, which would run it itself, out of reach
// of the recover.
func (u *ui) centre() {
	defer func() { _ = recover() }()
	u.win.CenterOnScreen()
}

// go2 switches the page and draws it.
func (u *ui) go2(p page) {
	if p != pageSignIn && p != pageKeys && p != pageNewKey && p != pageCreated && p != pageEditKey && p != pageDeleteKey {
		u.endKeys()
	}
	if p == pageSettings && p != u.page {
		// What the agent uses now; changed only by Save.
		s, _, _ := u.snapshot()
		u.addr.SetText(s.URL)
		u.approval.SetSelected(approvalLabel(s.Auth))
		u.offerLifetimes(u.lifetime, s.Auth, u.savedLifetime(s))
		u.atLogin.SetChecked(autostartOn())
		u.updateBox.SetChecked(u.wantsUpdates())
		u.askPhones(s.URL)
	}
	if p == pageStatus && p != u.page {
		u.askSSH()
		u.checkedFor = "" // asked again on each opening
	}
	u.page, u.message = p, ""
	u.renderWindow()
	u.focus()
}

// askSSH: whether ssh uses the agent, read again each time the status page
// opens (~/.ssh/config may have changed).
func (u *ui) askSSH() {
	go func() {
		uses := sshUsesAgent()
		fyne.Do(func() {
			changed := !u.sshKnown || u.sshUses != uses
			u.sshUses, u.sshKnown = uses, true
			if changed && u.page == pageStatus {
				u.renderWindow()
			}
		})
	}()
}

func (u *ui) focus() {
	if u.win == nil {
		return
	}
	switch u.page {
	case pageSignIn, pageTestPhone:
		u.win.Canvas().Focus(u.pass)
	case pageNewKey:
		u.win.Canvas().Focus(u.keyName)
	case pageSetup:
		u.win.Canvas().Focus(u.addr)
	}
}

// homePage: not set up - the setup; otherwise the state.
func (u *ui) homePage() page {
	s, seen, _ := u.snapshot()
	if seen && s.State == "unconfigured" && canChoose(s) {
		return pageSetup
	}
	return pageStatus
}

// submit: Enter in a field presses the page's main button.
func (u *ui) submit() {
	if u.passOK != nil {
		u.passOK()
		return
	}
	switch u.page {
	case pageSignIn:
		u.onSignIn()
	case pageNewKey:
		u.onCreateKey()
	case pageEditKey:
		u.onSaveKey()
	case pageSetup:
		u.onSetupContinue()
	}
}

// endKeys ends the keys flow: the session (and the password it holds) is
// dropped.
func (u *ui) endKeys() {
	if u.ks != nil {
		u.ks.close()
		u.ks = nil
		u.busy = false // what it was doing no longer reports
	}
	u.hemKeys, u.created, u.afterSignIn, u.setup = nil, nil, nil, false
	clear(u.ticked)
}

// closeWindow: hidden, not closed (the tray keeps the application); without a
// tray (yet) the window is the application and closing it quits. Closed
// while a sign waits for the password: that sign ends unsigned at once, as
// with Lock, instead of waiting out its time.
func (u *ui) closeWindow() {
	if !u.trayUp {
		u.app.Quit()
		return
	}
	u.win.Hide()
	if u.passCancel != nil {
		u.passCancel()
	}
	u.endKeys()
	u.pass.SetText("")
	if s, seen, _ := u.snapshot(); seen && s.Pending != nil && s.Pending.Password {
		u.onLock()
	}
}

// --- the tray menu ---

func (u *ui) renderMenu() {
	if u.desk == nil {
		return
	}
	if i := trayIcon(u.locked(), u.appIcon); i != u.trayShown {
		u.trayShown = i
		u.desk.SetSystemTrayIcon(i)
	}
	s, seen, down := u.snapshot()
	state := fyne.NewMenuItem(u.stateLine(), nil)
	state.Disabled = true
	items := []*fyne.MenuItem{state, fyne.NewMenuItemSeparator()}
	// The state, one action that follows it, the window, Quit (owner,
	// 2026-12-16): the window's pages reach the keys and the settings.
	if a := u.menuAction(s, seen, down); a != nil {
		items = append(items, a)
	}
	items = append(items, fyne.NewMenuItem("Open window", func() {
		u.askDue = true
		u.open(pageStatus)
	}))
	// Fyne adds Quit only to the first tray menu it renders, not to the ones
	// set later: so here, every time.
	quit := fyne.NewMenuItem("Quit", u.app.Quit)
	quit.IsQuit = true
	items = append(items, fyne.NewMenuItemSeparator(), quit)
	if u.menu == nil {
		u.menu = fyne.NewMenu(windowTitle)
	}
	u.menu.Items = items
	u.desk.SetSystemTrayMenu(u.menu)
}

// menuAction: the tray's one action for the state - start the agent when it
// is down, Set up while there are no keys, Use password while the phone is
// asked (no phone at hand), Lock while there is something to lock, otherwise
// Unlock (onUnlock). nil when there is nothing to do.
func (u *ui) menuAction(s Status, seen bool, down string) *fyne.MenuItem {
	switch {
	case down != "" && u.agentArgs != nil:
		return fyne.NewMenuItem("Start the agent", u.onStartAgent)
	case !seen:
		return nil
	case s.State == "unconfigured" && canChoose(s):
		return fyne.NewMenuItem("Set up...", func() { u.open(pageSetup) })
	case s.Auth == "remote+password" && s.Pending != nil && !s.Pending.Password:
		return fyne.NewMenuItem("Use password...", u.onUsePassword)
	case u.canLock(s, seen):
		return fyne.NewMenuItem("Lock", u.onLock)
	case canUnlock(s) || canUnlockPhone(s):
		return fyne.NewMenuItem("Unlock", u.onUnlock)
	}
	return nil
}

// --- drawing ---

func (u *ui) renderWindow() {
	if u.win == nil {
		return
	}
	s, seen, _ := u.snapshot()
	u.syncAgentWait(s, seen)
	// Unlocked meanwhile (the phone, ssh-add -X): nothing left to unlock.
	if u.unlocking && u.passHide != nil && seen && !canUnlock(s) {
		u.passHide()
	}
	var title string
	var c fyne.CanvasObject
	switch u.page {
	case pageSignIn:
		title, c = "Sign in to the HEM", u.signInPage(s)
	case pageKeys:
		title, c = "SSH keys", u.keysPage()
	case pageNewKey:
		title, c = "New SSH key", u.newKeyPage(s)
	case pageCreated:
		title, c = "New SSH key", u.createdPage()
	case pageSetup:
		title, c = "Set up", u.setupPage(s)
	case pageSettings:
		title, c = "Settings", u.settingsPage(s)
	case pageTestPhone:
		title, c = "Test the phone", u.testPhonePage(s)
	case pageEditKey:
		title, c = "Edit SSH key", u.editKeyPage(s)
	case pageDeleteKey:
		title, c = "Delete SSH key", u.deleteKeyPage(s)
	default:
		title, c = windowTitle, u.statusPage(s, seen)
	}
	if title != windowTitle {
		title = windowTitle + " - " + title
	}
	u.win.SetTitle(title)
	// A margin of its own: the window's padding alone puts the buttons
	// against the window's edge.
	u.win.SetContent(container.New(layout.NewCustomPaddedLayout(margin, margin, margin, margin), c))
	u.askUpdates()
}

// frame: a page - its content on top, its buttons at the bottom.
func frame(body fyne.CanvasObject, footer fyne.CanvasObject) fyne.CanvasObject {
	// The buttons get the same room above them as the window's edge gives
	// them below and on the right (margin).
	return container.NewBorder(nil, vbox(widget.NewSeparator(), gap(margin-theme.Padding()), footer), nil, nil, body)
}

func heading(s string) *widget.Label {
	l := widget.NewLabelWithStyle(s, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	l.SizeName = theme.SizeNameSubHeadingText
	l.Wrapping = fyne.TextWrapWord
	return l
}

func bold(s string) *widget.Label {
	return widget.NewLabelWithStyle(s, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
}

func wrapped(l *widget.Label) *widget.Label {
	l.Wrapping = fyne.TextWrapWord
	return l
}

func muted(s string) *widget.Label {
	l := widget.NewLabel(s)
	l.Wrapping = fyne.TextWrapWord
	l.Importance = widget.LowImportance
	return l
}

func primary(s string, f func()) *widget.Button {
	b := widget.NewButton(s, f)
	b.Importance = widget.HighImportance
	return b
}

func link(s string, f func()) *widget.Hyperlink {
	h := widget.NewHyperlink(s, nil)
	h.OnTapped = f
	return h
}

// form: fields with their labels on the left, aligned left (widget.Form
// aligns them right).
func form(fields ...[2]fyne.CanvasObject) fyne.CanvasObject {
	var objs []fyne.CanvasObject
	for _, f := range fields {
		objs = append(objs, f[0], f[1])
	}
	return container.New(layout.NewFormLayout(), objs...)
}

// field: a label (at the top of its row) and an input with an optional hint
// under it.
func field(label string, in fyne.CanvasObject, hint string) [2]fyne.CanvasObject {
	l := container.NewVBox(bold(label))
	if hint == "" {
		// Some room under it, as a hint gives: the rows do not run together.
		return [2]fyne.CanvasObject{l, container.New(layout.NewCustomPaddedVBoxLayout(0), in, gap(theme.Padding()*2))}
	}
	h := widget.NewLabel(hint)
	h.Wrapping = fyne.TextWrapWord
	h.Importance = widget.LowImportance
	h.SizeName = theme.SizeNameCaptionText
	return [2]fyne.CanvasObject{l, container.New(layout.NewCustomPaddedVBoxLayout(-theme.Padding()*2), in, h)}
}

// gap: empty vertical space.
func gap(h float32) fyne.CanvasObject {
	r := canvas.NewRectangle(color.Transparent)
	r.SetMinSize(fyne.NewSize(0, h))
	return r
}

// buttons: the page's footer - the buttons on the right, the main one last;
// on the left lead (may be nil) and the page's message, so a message never
// makes the page taller.
func (u *ui) buttons(lead fyne.CanvasObject, bs ...fyne.CanvasObject) fyne.CanvasObject {
	right := container.NewHBox(bs...)
	if u.message == "" {
		return container.NewBorder(nil, nil, centerV(lead), centerV(right), nil)
	}
	// One line (owner, 2026-12-16): beside the buttons when it fits there,
	// otherwise a line of its own above them; longer still, an ellipsis.
	l := widget.NewLabel(u.message)
	l.Truncation = fyne.TextTruncateEllipsis
	room := float32(winW) - 2*margin - 2*theme.Padding() - right.MinSize().Width - theme.Padding()
	if lead != nil {
		room -= lead.MinSize().Width + theme.Padding()
	}
	if fyne.MeasureText(u.message, theme.TextSize(), fyne.TextStyle{}).Width+2*theme.InnerPadding() <= room {
		return container.NewBorder(nil, nil, centerV(lead), centerV(right), l)
	}
	return container.NewVBox(l, container.NewBorder(nil, nil, centerV(lead), centerV(right), nil))
}

// centerV: o at its own height, in the middle of the row.
func centerV(o fyne.CanvasObject) fyne.CanvasObject {
	if o == nil {
		return nil
	}
	return container.NewVBox(layout.NewSpacer(), o, layout.NewSpacer())
}

// steps: the setup's progress (n of 3), nil outside the setup.
func (u *ui) steps(n int) fyne.CanvasObject {
	if !u.setup && u.page != pageSetup {
		return nil
	}
	p := widget.NewProgressBar()
	p.SetValue(float64(n) / 3)
	p.TextFormatter = func() string { return fmt.Sprintf("Step %d of 3", n) }
	return p
}

func vbox(objs ...fyne.CanvasObject) *fyne.Container {
	var keep []fyne.CanvasObject
	for _, o := range objs {
		if o != nil {
			keep = append(keep, o)
		}
	}
	return container.NewVBox(keep...)
}

func host(url string) string {
	h := strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	return strings.TrimSuffix(h, "/")
}

// --- Status ---

func (u *ui) statusPage(s Status, seen bool) fyne.CanvasObject {
	var icon fyne.Resource = theme.NewWarningThemedResource(theme.WarningIcon())
	switch {
	case seen && s.State == "ready":
		icon = theme.NewSuccessThemedResource(theme.ConfirmIcon())
	case seen && s.State == "waiting":
		icon = theme.NewPrimaryThemedResource(theme.HistoryIcon())
	}
	head := container.NewBorder(nil, nil, widget.NewIcon(icon), nil, heading(u.stateLine()))
	body := vbox(head)
	if seen && s.URL != "" {
		body.Add(muted(host(s.URL)))
	}
	if l := u.newerLink(fyne.TextAlignLeading); l != nil {
		body.Add(l)
	}
	if seen && s.Last != nil && s.Last.Result == "no_route" { // until something works
		l := wrapped(widget.NewLabel(noRouteHelp))
		l.Importance = widget.DangerImportance
		body.Add(l)
	}
	if seen && len(s.Keys) > 0 {
		u.checkKeys(s)
		keys := container.NewVBox()
		missing := 0
		for _, k := range s.Keys {
			var copy fyne.CanvasObject
			if hk, ok := servedKey(k); ok {
				copy = container.NewCenter(u.copyMenu(hk, func(f func(hemKey)) { f(hk) }))
			}
			name := oneLine(k.Comment)
			if k.Kid2 != "" {
				name += "  (post-quantum)"
			}
			label := widget.NewLabel(name)
			if u.missing[strings.ToLower(k.Kid)] {
				missing++
				label.SetText(name + " - not in the HEM")
				label.Importance = widget.DangerImportance
				copy = nil
			}
			keys.Add(container.NewBorder(nil, nil, nil, copy, label))
		}
		body.Add(widget.NewCard("", "", keys))
		if missing > 0 && canChoose(s) {
			rm := widget.NewButtonWithIcon("Remove missing", theme.DeleteIcon(), u.onRemoveMissing)
			if u.busy {
				rm.Disable()
			}
			body.Add(container.NewBorder(nil, nil, nil, rm, muted("Gone from the HEM.")))
		}
		if h := u.sshHint(); h != nil {
			body.Add(h)
		}
	}
	// Icons on the left, buttons on the right (owner, 2026-12-31: as Encedo
	// Bridge's).
	settings := widget.NewButtonWithIcon("", theme.SettingsIcon(), func() { u.go2(pageSettings) })
	if u.busy {
		settings.Disable()
	}
	about := widget.NewButtonWithIcon("", theme.InfoIcon(), u.about)
	bs := []fyne.CanvasObject{widget.NewButton("Close", u.win.Hide)}
	if seen && canChoose(s) {
		bs = append(bs, widget.NewButton("Keys...", func() { u.openKeys(s.URL, false) }))
	}
	switch {
	case seen && s.State == "unconfigured" && canChoose(s):
		bs = append(bs, primary("Set up...", func() { u.go2(pageSetup) }))
	case u.canLock(s, seen):
		bs = append(bs, primary("Lock", u.onLock))
	case seen && (canUnlock(s) || canUnlockPhone(s)):
		b := primary("Unlock", u.onUnlock)
		if u.busy {
			b.Disable()
		}
		bs = append(bs, b)
	}
	return frame(container.NewVScroll(body), u.buttons(container.NewHBox(settings, about), bs...))
}

// --- Unlock ---

// approveButtons: the footer of Sign in - Cancel, then Approve by password
// and Approve by phone, both green, named alike (owner, 2026-12-16); without
// the phone (none paired, or not this mode) one button, named single.
func (u *ui) approveButtons(cancel func(), single string, byPass, byPhone func()) fyne.CanvasObject {
	bs := []fyne.CanvasObject{widget.NewButton("Cancel", cancel)}
	if byPhone == nil {
		bs = append(bs, primary(single, byPass))
	} else {
		bs = append(bs, primary("Approve by password", func() {
			if u.pass.Text == "" { // never the phone in its place
				u.say(humanError(errNoPassword))
				return
			}
			byPass()
		}), primary("Approve by phone", byPhone))
	}
	for _, b := range bs[1:] {
		if u.busy {
			b.(*widget.Button).Disable()
		}
	}
	return u.buttons(nil, bs...)
}

// phonePaired: a phone is known to be paired with the HEM at url (asked
// once; the page is drawn again when the answer comes).
func (u *ui) phonePaired(url string) bool {
	u.askPhones(url)
	return u.phonesAddr == url && u.phones == pairYes
}

// onUnlock, from the tray and the window alike (owner, 2026-12-30): with a
// phone paired it is asked at once - the bubble says so, an open window counts
// down - else the window asks for the password. For how long: Settings.
func (u *ui) onUnlock() {
	s, seen, _ := u.snapshot()
	switch {
	case u.busy || !seen:
	case !passwordAllowed(s):
		if canUnlockPhone(s) {
			u.onUnlockPhone()
		}
	case !canUnlock(s):
	case !canUnlockPhone(s): // the password only
		u.unlockByPassword()
	case u.phonePaired(s.URL):
		u.onUnlockPhone()
	default: // not known yet, or none when last asked
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			p, names := phonePaired(ctx, s.URL)
			u.do(func() {
				u.phones, u.phonesAddr, u.phoneNames = p, s.URL, names
				if p == pairYes {
					u.onUnlockPhone()
				} else {
					u.unlockByPassword()
				}
			})
		}()
	}
}

// unlockByPassword: the window, with the password's modal over it.
func (u *ui) unlockByPassword() {
	u.open(pageStatus)
	u.askUnlock()
}

// askUnlock: the modal; after a failed login again. Cancel ends a sign that
// waits for the password, as Lock does.
func (u *ui) askUnlock() {
	if u.askPassword("Unlock", u.unlockWith, func() {
		if s, seen, _ := u.snapshot(); seen && s.Pending != nil && s.Pending.Password {
			u.onLock()
		}
	}) != nil {
		u.unlocking = true
	}
}

func (u *ui) unlockWith(pass []byte) {
	s, seen, _ := u.snapshot()
	if u.busy || !seen || !passwordAllowed(s) || !canUnlock(s) {
		clear(pass)
		return
	}
	u.busy, u.message = true, "Logging in to the HEM..."
	u.renderWindow()
	go func() {
		exp, err := u.login(s, pass, u.savedLifetime(s))
		fyne.Do(func() {
			u.busy = false
			if err != nil {
				u.message = "Not unlocked: " + humanError(err)
				u.renderWindow()
				if u.page == pageStatus {
					u.askUnlock()
				}
				return
			}
			u.go2(pageStatus)
			u.win.Hide()
			if u.remembering() {
				u.notify("Unlocked", "Signing until Lock.")
			} else {
				u.notify("Unlocked", "Signing until "+exp.Format("15:04"))
			}
		})
	}()
}

// onUnlockPhone: the agent asks the phone for a token now, so that the next
// ssh does not wait for it (remote modes). The bubble, and the countdown of an
// open window, come with the state (apply).
func (u *ui) onUnlockPhone() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := ask(ctx, u.control, Request{Op: "unlock_phone"}); err != nil {
			msg := humanError(err)
			u.do(func() { u.notify("Phone not asked", msg) })
		}
	}()
}

// --- the setup and Settings ---

func (u *ui) setupPage(s Status) fyne.CanvasObject {
	if s.URL != "" && u.addr.Text == "" {
		u.addr.SetText(s.URL)
	}
	if s.URLFixed {
		u.addr.SetText(s.URL)
		u.addr.Disable()
	} else {
		u.addr.Enable()
	}
	body := vbox(u.steps(1), heading("Where is your HEM?"),
		muted("The address of your Encedo HEM, as in Encedo Manager."),
		form(field("HEM address", u.addr, "")),
		muted("Next: sign in with the HEM password or the phone, then pick an SSH key or make a new one. After that the window only unlocks."))
	b := primary("Continue", u.onSetupContinue)
	if u.busy {
		b.Disable()
	}
	return frame(body, u.buttons(nil, b))
}

// onSetupContinue: the address answers as a HEM - then its keys.
func (u *ui) onSetupContinue() {
	if u.busy {
		return
	}
	addr := strings.TrimRight(strings.TrimSpace(u.addr.Text), "/")
	if !isHTTPS(addr) {
		u.message = "The HEM address must start with https://"
		u.renderWindow()
		return
	}
	u.busy, u.message = true, "Looking for the HEM..."
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ks := newKeySession(addr, nil, false)
		v, err := ks.c.GetVersion(ctx)
		ks.close()
		fyne.Do(func() {
			u.busy = false
			if err != nil {
				u.message = "No HEM there: " + humanError(err)
				u.renderWindow()
				return
			}
			log.Printf("hem-ssh-agent-gui: HEM at %s, firmware %s", addr, v.FWV)
			u.openKeys(addr, true)
		})
	}()
}

func (u *ui) settingsPage(s Status) fyne.CanvasObject {
	if s.URLFixed {
		u.addr.SetText(s.URL)
	}
	enable(u.addr, !s.URLFixed && s.Chosen != "")
	enable(u.approval, !s.AuthFixed && s.Chosen != "")
	enable(u.lifetime, !s.TTLFixed && s.Chosen != "")
	rows := [][2]fyne.CanvasObject{
		field("HEM address", u.addr, "Another address means choosing its keys again."),
		field("Approve with", u.approval, u.phoneHint(s.URL)),
		field("Unlock for", u.lifetime, lifetimeHint(approvalName(u.approval.Selected))),
		field("Appearance", u.look, ""),
	}
	if autostartSupported {
		rows = append(rows, field("Start at login", u.atLogin, "Opens this window and the agent when you log in."))
	}
	rows = append(rows, field("New versions", u.updateBox, "Asks GitHub once a day; it sees this IP address."))
	fields := form(rows...)
	// The keys: Keys... on the status page; a new address opens them on Save.
	test := widget.NewButton("Test phone", func() { u.go2(pageTestPhone) })
	if s.URL == "" || u.phonesAddr != s.URL || u.phones != pairYes {
		test.Disable() // no phone paired, or not known yet
	}
	body := vbox(fields, gap(theme.Padding()*3), container.NewHBox(test, widget.NewButton("Show log", u.onLog)))
	if s.KeysFixed || s.URLFixed || s.AuthFixed || s.TTLFixed {
		body.Add(muted("Greyed out: named in the configuration file (" + agentConfigHint() + ")."))
	}
	save := primary("Save", u.onSaveSettings)
	if u.busy {
		save.Disable()
	}
	return frame(container.NewVScroll(body), u.buttons(nil, widget.NewButton("Cancel", func() { u.go2(pageStatus) }), save))
}

type disabler interface {
	Enable()
	Disable()
}

func enable(w disabler, on bool) {
	if on {
		w.Enable()
	} else {
		w.Disable()
	}
}

// onSaveSettings: the approval and the lifetime go to chosen.toml and the
// agent reloads (which locks it: its tokens were got the old way); another
// address opens Keys... for it - the keys of the old one do not count.
func (u *ui) onSaveSettings() {
	if u.busy {
		return
	}
	// Start at login and new versions first: this window's own, the agent not
	// needed.
	own := false
	if autostartSupported && u.atLogin.Checked != autostartOn() {
		if err := setAutostart(u.atLogin.Checked); err != nil {
			log.Printf("hem-ssh-agent-gui: start at login: %v", err)
			u.say("Start at login not changed - Show log says why.")
			return
		}
		own = true
	}
	if u.updateBox.Checked != u.wantsUpdates() {
		u.setUpdates(u.updateBox.Checked)
		own = true
	}
	s, seen, _ := u.snapshot()
	addr := strings.TrimRight(strings.TrimSpace(u.addr.Text), "/")
	auth, secs := approvalName(u.approval.Selected), lifetimeSeconds(u.lifetime.Selected)
	ttl := tokenTTL(secs)
	choosable := seen && s.Chosen != ""
	newAddr := choosable && !s.URLFixed && addr != s.URL
	newAuth := choosable && ((!s.AuthFixed && auth != s.Auth) || (!s.TTLFixed && secs != u.savedLifetime(s)))
	if newAddr && !isHTTPS(addr) {
		u.say("The HEM address must start with https://")
		return
	}
	if newAuth && !newAddr && auth == "remote" && u.phonesAddr == s.URL && u.phones == pairNone {
		u.say("No phone is paired with this HEM - pair one in Encedo Manager, or keep the password.")
		return
	}
	if !newAddr && !newAuth {
		if own {
			u.say("Saved.")
		} else {
			u.say("Nothing changed.")
		}
		return
	}
	if newAuth {
		if s.AuthFixed {
			auth = ""
		}
		if s.TTLFixed {
			ttl = 0
		}
		u.busy = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := writeChosenAuth(s.Chosen, auth, ttl)
			if err == nil {
				_, err = ask(ctx, u.control, Request{Op: "reload"})
			}
			fyne.Do(func() {
				u.busy = false
				if err != nil {
					log.Printf("hem-ssh-agent-gui: saving the settings: %v", err)
					u.say("Not saved: " + humanError(err))
					return
				}
				if !s.TTLFixed {
					u.app.Preferences().SetInt(prefKeepFor, min(secs, 0)) // untilLock, or 0
				}
				u.forget() // a remembered password belonged to the old way
				if newAddr {
					if auth != "" {
						s.Auth = auth
					}
					if ttl != 0 {
						s.TTL = ttl
					}
					u.openKeysAs(addr, false, s)
					return
				}
				if s.State == "ready" || s.Kept {
					u.say("Saved. The agent is locked - unlock it again.")
				} else {
					u.say("Saved.")
				}
			})
		}()
		return
	}
	u.openKeys(addr, false)
}

// askPhones asks the HEM at url whether a phone is paired with it; Settings
// shows the answer under Approve with.
func (u *ui) askPhones(url string) {
	if u.control == "" || url == "" || (url == u.phonesAddr && u.phones != pairUnknown) { // no agent (tests): not asked
		return
	}
	u.phones, u.phonesAddr, u.phoneNames = pairUnknown, url, ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p, names := phonePaired(ctx, url)
		fyne.Do(func() {
			if u.phonesAddr != url {
				return // another HEM since
			}
			u.phones, u.phoneNames = p, names
			if u.page == pageSettings || u.page == pageNewKey || u.page == pageSignIn {
				u.renderWindow()
			}
		})
	}()
}

func (u *ui) phoneHint(url string) string {
	if url == u.phonesAddr {
		switch u.phones {
		case pairYes:
			return "A phone is paired with this HEM."
		case pairNone:
			return "No phone is paired with this HEM - pair one in Encedo Manager."
		}
	}
	return "Phone: the Encedo Authenticator paired with this HEM."
}

var approvalLabels = []string{"Password", "Phone", "Phone, or the password"}

func approvalName(label string) string {
	switch label {
	case "Phone":
		return "remote"
	case "Phone, or the password":
		return "remote+password"
	}
	return "password"
}

func approvalLabel(auth string) string {
	switch auth {
	case "remote":
		return "Phone"
	case "remote+password":
		return "Phone, or the password"
	}
	return "Password"
}

// untilLock: unlocked until Lock - with the password the window renews the
// token meanwhile (login), the phone is asked for the longest one.
const untilLock = -1

// maxTTL: the longest token the HEM issues, seconds (12 h).
const maxTTL = 12 * 3600

var lifetimeChoices = []struct {
	label string
	secs  int
}{
	{"5 minutes", 300}, {"15 minutes", 900},
	{"1 hour", 3600}, {"4 hours", 4 * 3600}, {"12 hours", maxTTL}, {"Until Lock", untilLock},
}

// defaultTTL: src/config.rs DEFAULT_TTL, and what the Encedo Authenticator
// offers when it is asked for no lifetime.
const defaultTTL = 900

// tokenTTL: the lifetime to ask a token for.
func tokenTTL(secs int) int {
	if secs == untilLock {
		return maxTTL
	}
	return secs
}

// savedLifetime: how long an unlock lasts by Settings - the agent's ttl, or
// until Lock (a preference of this window's; the phone alone cannot).
func (u *ui) savedLifetime(s Status) int {
	switch {
	case !s.TTLFixed && passwordAllowed(s) && u.keepsUntilLock():
		return untilLock
	case s.TTL > 0:
		return s.TTL
	}
	return defaultTTL
}

// offerLifetimes: the choices for a way of approving, secs chosen.
func (u *ui) offerLifetimes(sel *widget.Select, auth string, secs int) {
	if auth == "remote" && secs == untilLock {
		secs = maxTTL
	}
	sel.Options = lifetimeOptions(secs, auth != "remote")
	sel.SetSelected(lifetimeLabel(secs))
}

func lifetimeHint(auth string) string {
	switch auth {
	case "remote":
		return "The phone is asked for this and may choose another time."
	case "remote+password":
		return "The phone may choose another time."
	}
	return "How long one password login signs."
}

// testPhonePage: the HEM sends eight digits to the paired phones, the
// Authenticator shows them - a check that the phone gets what the HEM sends.
func (u *ui) testPhonePage(s Status) fyne.CanvasObject {
	body := vbox(heading("Test the phone"),
		muted("The HEM sends eight digits to the paired phone."),
		muted("The Encedo Authenticator shows them; nothing changes."),
		form(field("Password", u.pass, "The HEM password: sending the test needs a login.")))
	send := primary("Send", u.onTestPhone)
	if u.busy {
		send.Disable()
	}
	return frame(body, u.buttons(nil, widget.NewButton("Back", func() { u.go2(pageSettings) }), send))
}

func (u *ui) onTestPhone() {
	s, _, _ := u.snapshot()
	if u.busy || s.URL == "" {
		return
	}
	if u.pass.Text == "" {
		u.say(humanError(errNoPassword))
		return
	}
	pass := []byte(u.pass.Text)
	u.pass.SetText("")
	u.busy, u.message = true, "Sending..."
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		code, sent, err := testPhones(ctx, s.URL, pass)
		clear(pass)
		fyne.Do(func() {
			u.busy = false
			switch {
			case err != nil:
				u.say(testPhoneError(err))
			case sent == 0:
				u.say("The HEM has a paired phone, but the test did not go out - try again in a minute.")
			default:
				u.say(fmt.Sprintf("Sent. The phone should show %s %s.", code[:4], code[4:]))
			}
		})
	}()
}

// testPhoneError: the broker's answers to a test, said plainly.
func testPhoneError(err error) string {
	var he *hem.HemError
	if errors.As(err, &he) {
		switch he.Status {
		case 409:
			return "The phone no longer gets messages - pair it again in Encedo Manager."
		case 429:
			return "Tested a moment ago - try again in a minute."
		case 502:
			return "The message service failed - try again later."
		}
	}
	if errors.Is(err, errNoPhone) {
		return "No phone is paired with this HEM - pair one in Encedo Manager."
	}
	return "Not sent: " + humanError(err)
}

func lifetimeLabel(secs int) string {
	for _, c := range lifetimeChoices {
		if c.secs == secs {
			return c.label
		}
	}
	return fmt.Sprintf("%d seconds", secs)
}

// lifetimeOptions: the choices, plus the current one when the configuration
// or an older window set another.
func lifetimeOptions(current int, lock bool) []string {
	var out []string
	for _, c := range lifetimeChoices {
		if c.secs != untilLock || lock {
			out = append(out, c.label)
		}
	}
	if l := lifetimeLabel(current); !slices.Contains(out, l) {
		out = append(out, l)
	}
	return out
}

func lifetimeSeconds(label string) int {
	for _, c := range lifetimeChoices {
		if c.label == label {
			return c.secs
		}
	}
	var n int
	if _, err := fmt.Sscanf(label, "%d seconds", &n); err == nil {
		return n
	}
	return defaultTTL
}

func agentConfigHint() string { return "config.toml" }

// --- the keys flow ---

// openKeys starts the keys flow for the HEM at addr: its SSH keys are
// searched - without a login when the HEM allows it, otherwise Sign in.
func (u *ui) openKeys(addr string, setup bool) {
	s, _, _ := u.snapshot()
	u.openKeysAs(addr, setup, s)
}

// openKeysAs: openKeys with the state given - Settings has just changed it and
// the agent's snapshot may still be the old one.
func (u *ui) openKeysAs(addr string, setup bool, s Status) {
	u.endKeys()
	u.setup, u.ksAddr = setup, addr
	if addr == s.URL {
		for _, k := range s.Keys {
			u.ticked[strings.ToLower(k.Kid)] = true
		}
	}
	u.ks = newKeySession(addr, nil, s.Auth == "remote" || s.Auth == "remote+password")
	u.ks.wait, u.ks.askPass = u.windowPhoneWait, u.windowAskPass(u.ks)
	u.ks.ttl = tokenTTL(u.savedLifetime(s))
	u.page, u.message = pageKeys, ""
	if u.ks.phone || !authOpen(s) {
		u.search()
		return
	}
	// The first setup: a paired phone approves it, as Set up says. Without
	// one, or when the HEM does not tell, the password.
	ks := u.ks
	u.busy, u.message = true, "Looking for the HEM's SSH keys..."
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p, names := phonePaired(ctx, addr)
		u.do(func() {
			if u.ks != ks {
				return // closed meanwhile
			}
			u.phones, u.phonesAddr, u.phoneNames = p, addr, names
			ks.phone, ks.adopt = p == pairYes, p == pairYes
			u.search()
		})
	}()
}

// search lists the HEM's SSH keys with the session as it is.
func (u *ui) search() {
	ks := u.ks
	u.busy, u.message = true, "Looking for the HEM's SSH keys..."
	if len(ks.pass) == 0 && ks.phone {
		u.message += " Approve on your phone if it asks."
	}
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), keysTimeout)
		defer cancel()
		keys, err := ks.search(ctx)
		fyne.Do(func() {
			if u.ks != ks {
				return // closed meanwhile
			}
			u.busy = false
			switch {
			case errors.Is(err, errPasswordNeeded):
				u.signIn(func(pass []byte) {
					u.ks.pass = pass
					u.page = pageKeys
					u.search()
				})
				return
			case errors.Is(err, errNoSSHKeys):
				u.hemKeys, u.message = []hemKey{}, "No SSH keys in the HEM yet."
			case err != nil:
				ks.refused(err)
				u.message = "Keys not listed: " + keysError(err)
			default:
				u.hemKeys, u.message = keys, ""
			}
			u.renderWindow()
		})
	}()
}

// signIn shows Sign in; then runs with the password typed (or nil when the
// phone is chosen).
func (u *ui) signIn(then func(pass []byte)) {
	u.afterSignIn = then
	u.page, u.message = pageSignIn, ""
	u.renderWindow()
	u.focus()
}

func (u *ui) signInPage(s Status) fyne.CanvasObject {
	body := vbox(u.steps(2), heading("Sign in to the HEM"),
		muted("To list its SSH keys and read their public keys - "+host(u.ksAddr)),
		form(field("Password", u.pass, "")))
	var phone func()
	if u.ks != nil && u.ks.phone && u.phonePaired(u.ksAddr) {
		phone = func() {
			if f := u.afterSignIn; f != nil {
				u.afterSignIn = nil
				f(nil)
			}
		}
	}
	return frame(body, u.approveButtons(u.cancelKeys, "Sign in", u.onSignIn, phone))
}

func (u *ui) onSignIn() {
	if u.pass.Text == "" {
		u.message = humanError(errNoPassword)
		u.renderWindow()
		return
	}
	pass := []byte(u.pass.Text)
	u.pass.SetText("")
	if f := u.afterSignIn; f != nil {
		u.afterSignIn = nil
		f(pass)
	}
}

func (u *ui) cancelKeys() {
	if u.setup {
		u.go2(pageSetup)
		return
	}
	u.go2(pageStatus)
}

func (u *ui) keysPage() fyne.CanvasObject {
	tick := fmt.Sprintf("Tick the keys ssh and git may use, up to %d", maxKeys)
	if slices.ContainsFunc(u.hemKeys, hemKey.pqc) {
		tick = fmt.Sprintf("Tick the keys to use, up to %d (post-quantum counts as 2)", maxKeys)
	}
	// One line: the space above the list is measured before a text wraps, and a
	// second line would run into the list.
	say := muted(tick)
	say.Wrapping, say.Truncation = fyne.TextWrapOff, fyne.TextTruncateEllipsis
	top := vbox(u.steps(3), say)
	rows := container.NewVBox()
	for i := range u.hemKeys {
		if i > 0 {
			rows.Add(widget.NewSeparator())
		}
		rows.Add(u.keyRow(i))
	}
	var list fyne.CanvasObject = layout.NewSpacer()
	if u.busy && u.hemKeys == nil {
		a := widget.NewActivity()
		a.Start()
		list = container.NewCenter(a)
	} else if len(u.hemKeys) > 0 {
		list = widget.NewCard("", "", rows)
	}
	add := widget.NewButtonWithIcon("New SSH key...", theme.ContentAddIcon(), func() {
		u.keyName.SetText("")
		u.keyAddr.SetText("")
		u.keyType.SetSelected("ssh-ed25519")
		u.page, u.message = pageNewKey, ""
		u.renderWindow()
		u.focus()
	})
	add.Importance = widget.LowImportance
	if u.busy || u.hemKeys == nil {
		add.Disable()
	}
	row := container.NewBorder(nil, nil, add, nil)
	body := container.NewBorder(top, row, nil, nil, container.NewVScroll(list))
	u.useBtn = primary("", u.onUseKeys)
	u.countTicked()
	return frame(body, u.buttons(nil, widget.NewButton("Cancel", u.cancelKeys), u.useBtn))
}

// countTicked: the main button says how many keys it serves.
func (u *ui) countTicked() {
	n, slots := 0, 0
	for _, k := range u.hemKeys {
		if u.ticked[k.KID] {
			n++
			slots += len(k.kids())
		}
	}
	switch n {
	case 1:
		u.useBtn.SetText("Use 1 key")
	default:
		u.useBtn.SetText(fmt.Sprintf("Use %d keys", n))
	}
	if n == 0 || slots > maxKeys || u.busy {
		u.useBtn.Disable()
	} else {
		u.useBtn.Enable()
	}
}

func (u *ui) keyRow(i int) fyne.CanvasObject {
	k := u.hemKeys[i]
	chk := widget.NewCheck("", nil)
	chk.SetChecked(u.ticked[k.KID])
	chk.OnChanged = func(on bool) { // after SetChecked: it calls OnChanged
		u.ticked[k.KID] = on
		u.countTicked()
	}
	label := strings.TrimSpace(oneLine(k.Label))
	if label == "" {
		label = "(no label)"
	}
	if k.pqc() {
		label += "  (post-quantum)"
	}
	sub := "kid " + k.KID[:min(16, len(k.KID))] + "..."
	if fp, err := fingerprint(k); err == nil {
		sub = fp
	}
	if k.Addr != "" {
		sub = k.Addr + "  ·  " + sub
	}
	fp := widget.NewLabelWithStyle(sub, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	fp.Importance = widget.LowImportance
	fp.SizeName = theme.SizeNameCaptionText
	fp.Truncation = fyne.TextTruncateEllipsis
	name := bold(label)
	name.Truncation = fyne.TextTruncateEllipsis
	text := container.New(layout.NewCustomPaddedVBoxLayout(-12), name, fp)
	return container.NewBorder(nil, nil, chk, container.NewCenter(u.copyButton(k)), text)
}

// copyButton: Copy, and a menu of what to copy or where to put the public key.
func (u *ui) copyButton(k hemKey) *widget.Button {
	return u.copyMenu(k, func(f func(hemKey)) { u.withPub(k.KID, f) })
}

// copyMenu: Copy with its menu for key k; with runs an item once the public
// key is known.
func (u *ui) copyMenu(k hemKey, with func(func(hemKey))) *widget.Button {
	var b *widget.Button
	text := "Copy"
	if u.page == pageKeys {
		text = "Key" // the menu holds Edit and Delete too
	}
	b = widget.NewButtonWithIcon(text, theme.MenuDropDownIcon(), func() {
		items := []*fyne.MenuItem{fyne.NewMenuItem("Copy public key", func() { with(u.copyPublic) })}
		items = append(items,
			fyne.NewMenuItem("Copy as git signer", func() { with(u.copySigner) }),
			fyne.NewMenuItem("Copy fingerprint", func() { with(u.copyFingerprint) }))
		if cmd := sshCommand(k.Addr); cmd != "" {
			items = append(items, fyne.NewMenuItem("Copy "+cmd, func() {
				u.app.Clipboard().SetContent(cmd)
				u.say("Copied: " + cmd)
			}))
		}
		items = append(items,
			fyne.NewMenuItemSeparator(),
			fyne.NewMenuItem("Save to ~/.ssh", func() { with(u.savePub) }))
		if u.page == pageKeys && u.ks != nil {
			items = append(items, fyne.NewMenuItemSeparator(),
				fyne.NewMenuItem("Edit...", func() { with(u.openEditKey) }),
				fyne.NewMenuItem("Delete...", func() { with(u.openDeleteKey) }))
		}
		m := fyne.NewMenu("", items...)
		widget.ShowPopUpMenuAtRelativePosition(m, u.win.Canvas(), fyne.NewPos(0, b.Size().Height), b)
	})
	b.IconPlacement = widget.ButtonIconTrailingText
	return b
}

// servedKey: a key the agent serves, from its public key line.
func servedKey(k KeyInfo) (hemKey, bool) {
	if scheme, mldsa, half := parseComposite(k.Public); scheme != nil {
		kid2 := k.Kid2
		if kid2 == "" {
			kid2 = "?" // an agent that does not report the half: a pair all the same
		}
		return hemKey{KID: k.Kid, Label: k.Comment, PubKey: mldsa, KID2: kid2, PubKey2: half, Scheme: scheme}, true
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Public))
	if err != nil {
		return hemKey{}, false
	}
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return hemKey{}, false
	}
	ed, ok := cpk.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return hemKey{}, false
	}
	return hemKey{KID: k.Kid, Label: k.Comment, PubKey: ed}, true
}

// sshHint: whether ssh uses the agent, and if not known to, the line that
// makes it.
func (u *ui) sshHint() fyne.CanvasObject {
	switch {
	case !u.sshKnown:
		return nil
	case u.sshUses:
		return muted("ssh uses these keys for every host.")
	}
	line := sshLine()
	code := widget.NewLabelWithStyle(line, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	code.SizeName = theme.SizeNameCaptionText
	code.Truncation = fyne.TextTruncateEllipsis
	cp := widget.NewButtonWithIcon("", theme.ContentCopyIcon(), func() {
		u.app.Clipboard().SetContent(line)
		u.say("Copied - paste it into ~/.ssh/config, under Host * or the hosts.")
	})
	return vbox(muted("For ssh to use these keys, ~/.ssh/config needs:"),
		container.NewBorder(nil, nil, nil, cp, code))
}

// withPub runs f with the key once its public key is known - read from the
// HEM first when the search did not return it (a keymgmt:use token).
func (u *ui) withPub(kid string, f func(hemKey)) {
	i := slicesIndex(u.hemKeys, kid)
	if i < 0 {
		return
	}
	if u.hemKeys[i].read() {
		f(u.hemKeys[i])
		return
	}
	ks := u.ks
	if ks == nil || u.busy {
		return
	}
	u.busy, u.message = true, "Reading the public key..."
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), keysTimeout)
		defer cancel()
		one := []hemKey{u.hemKeys[i]}
		_, err := ks.complete(ctx, one)
		fyne.Do(func() {
			if u.ks != ks {
				return
			}
			u.busy = false
			switch {
			case errors.Is(err, errPasswordNeeded):
				back := u.page
				u.signIn(func(pass []byte) {
					u.ks.pass = pass
					u.page = back
					u.renderWindow()
					u.withPub(kid, f)
				})
				return
			case err != nil:
				u.message = "Public key not read: " + keysError(err)
				u.renderWindow()
				return
			}
			u.hemKeys[i] = one[0]
			if u.created != nil && u.created.KID == kid {
				*u.created = one[0]
			}
			u.message = ""
			u.renderWindow()
			f(u.hemKeys[i])
		})
	}()
}

func slicesIndex(keys []hemKey, kid string) int {
	for i, k := range keys {
		if k.KID == kid {
			return i
		}
	}
	return -1
}

func (u *ui) say(msg string) {
	u.message = msg
	u.renderWindow()
}

func (u *ui) copyPublic(k hemKey) {
	line, err := opensshLine(k)
	if err != nil {
		u.say("No public key: " + err.Error())
		return
	}
	u.app.Clipboard().SetContent(line)
	u.say("Public key of \"" + oneLine(k.Label) + "\" copied.")
}

// copySigner: a git allowed_signers line - the principal (git's user.email,
// "*" when none is set) and the key, without its comment.
func (u *ui) copySigner(k hemKey) {
	pub, err := k.sshKey()
	if err != nil {
		u.say("No public key: " + err.Error())
		return
	}
	who := "*"
	if out, err := exec.Command("git", "config", "--get", "user.email").Output(); err == nil {
		if e := strings.TrimSpace(string(out)); e != "" {
			who = e
		}
	}
	u.app.Clipboard().SetContent(who + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))))
	u.say("allowed_signers line for " + who + " copied.")
}

func (u *ui) copyFingerprint(k hemKey) {
	fp, err := fingerprint(k)
	if err != nil {
		u.say("No public key: " + err.Error())
		return
	}
	u.app.Clipboard().SetContent(fp)
	u.say("Fingerprint copied: " + fp)
}

// fingerprint: as ssh-add -l and ssh-keygen -l show it.
func fingerprint(k hemKey) (string, error) {
	pub, err := k.sshKey()
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(pub), nil
}

// savePub writes the key to ~/.ssh/<label>.pub (owner, 2026-12-16: no
// dialog - the place is known, and Copy takes it anywhere else). An existing file is not overwritten: the same
// key there is said, another key gets -2, -3, ...
func (u *ui) savePub(k hemKey) {
	line, err := opensshLine(k)
	if err != nil {
		u.say("No public key: " + err.Error())
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		u.say("Not saved: no home directory.")
		return
	}
	path, err := savePubIn(filepath.Join(home, ".ssh"), fileName(k.Label), line)
	switch {
	case errors.Is(err, os.ErrExist):
		u.say("Already saved as ~/.ssh/" + filepath.Base(path) + ".")
	case err != nil:
		u.say("Not saved: " + err.Error())
	default:
		u.say("Saved as ~/.ssh/" + filepath.Base(path) + ".")
	}
}

// savePubIn writes line to dir/<base>.pub, or <base>-2.pub ... when that
// holds another key; os.ErrExist with the path when the key is there.
func savePubIn(dir, base, line string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	blob := strings.Fields(line)[1]
	for n := 1; n < 100; n++ {
		name := base + ".pub"
		if n > 1 {
			name = fmt.Sprintf("%s-%d.pub", base, n)
		}
		path := filepath.Join(dir, name)
		old, err := os.ReadFile(path)
		if err == nil {
			if f := strings.Fields(string(old)); len(f) > 1 && f[1] == blob {
				return path, os.ErrExist
			}
			continue // another key
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return "", err
		}
		if _, err := f.WriteString(line + "\n"); err != nil {
			f.Close()
			return "", err
		}
		return path, f.Close()
	}
	return "", errors.New("too many files with that name in ~/.ssh")
}

func fileName(label string) string {
	f := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '_'
	}, strings.TrimSpace(label))
	if f == "" {
		return "hem-ssh-key"
	}
	return f
}

// onUseKeys: the keys ticked, in the list's order, are read, written to
// chosen.toml and served; the login that read them unlocks the agent.
func (u *ui) onUseKeys() {
	s, _, _ := u.snapshot()
	var picked []hemKey
	for _, k := range u.hemKeys {
		if u.ticked[k.KID] {
			picked = append(picked, k)
		}
	}
	slots := 0
	for _, k := range picked {
		slots += len(k.kids())
	}
	if len(picked) == 0 || slots > maxKeys || u.busy || u.ks == nil {
		return
	}
	ks, addr := u.ks, u.ksAddr
	secs := u.savedLifetime(s)
	u.busy, u.message = true, "Reading the chosen keys..."
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), keysTimeout)
		defer cancel()
		tok, err := ks.complete(ctx, picked)
		if errors.Is(err, errPasswordNeeded) {
			fyne.Do(func() {
				u.busy = false
				u.signIn(func(pass []byte) {
					u.ks.pass = pass
					u.page = pageKeys
					u.renderWindow()
					u.onUseKeys()
				})
			})
			return
		}
		msg := ""
		switch {
		case err != nil:
			ks.refused(err)
			msg = "Keys not read: " + keysError(err)
		default:
			err := writeChosen(s.Chosen, addr, picked)
			if err == nil && ks.adopt && len(ks.pass) == 0 {
				err = writeChosenAuth(s.Chosen, "remote+password", 0)
			}
			if err != nil {
				log.Printf("hem-ssh-agent-gui: writing %s: %v", s.Chosen, err)
				msg = "The choice could not be saved."
			} else if _, err := ask(ctx, u.control, Request{Op: "reload"}); err != nil {
				msg = "Saved, but the agent did not take it: " + humanError(err)
			} else {
				msg = fmt.Sprintf("%d key(s) chosen - the agent serves them now.", len(picked))
				// The password typed in this flow unlocks the agent too, as
				// Unlock does (for the time in Settings) - not asked again.
				// Without one, the login that read the keys holds the scopes
				// the agent signs with: handed over, the first ssh needs no
				// second approval.
				if len(ks.pass) > 0 && passwordAllowed(s) {
					st := Status{URL: addr, TTL: s.TTL}
					for _, k := range picked {
						st.Keys = append(st.Keys, KeyInfo{Kid: k.KID, Kid2: k.KID2, Comment: k.Label})
					}
					if _, err := u.login(st, slices.Clone(ks.pass), secs); err != nil {
						log.Printf("hem-ssh-agent-gui: unlocking after Use keys: %v", err)
					} else {
						msg += " Unlocked."
					}
				} else if tok != "" {
					if _, err := ask(ctx, u.control, Request{Op: "token", Build: currentBuild(), Token: tok, Source: ks.source()}); err != nil {
						log.Printf("hem-ssh-agent-gui: the keys' token not handed over: %v", err)
					} else {
						msg += " Unlocked."
					}
				}
			}
		}
		fyne.Do(func() {
			u.busy = false
			if err == nil && strings.HasSuffix(msg, ".") && !strings.HasPrefix(msg, "Saved,") && !strings.HasPrefix(msg, "The choice") {
				u.go2(pageStatus)
			}
			u.say(msg)
		})
	}()
}

// keysError: humanError, plus what only the keys flow runs into.
func keysError(err error) string {
	switch {
	case errors.Is(err, errNoSSHKeys):
		return "The HEM has no SSH keys for this agent."
	case errors.Is(err, errPasswordNeeded):
		return "The HEM wants a login - sign in with the HEM password."
	case errors.Is(err, errCancelled):
		return "Cancelled."
	}
	var he *hem.HemError
	if errors.As(err, &he) && he.Status == 403 {
		return "The HEM does not allow this with that login."
	}
	return humanError(err)
}

// --- New SSH key ---

func (u *ui) newKeyPage(s Status) fyne.CanvasObject {
	// The key - label, type (OpenSSH's names), address; the password in a
	// modal of its own (owner, 2026-12-30).
	return frame(vbox(heading("New SSH key"), form(
		field("Label", u.keyName, "Shown in the list and in ssh-add -l"),
		field("Type", u.keyType, ""),
		field("Address", u.keyAddr, "Optional, [login@]host[:port]. Readable without a login."),
	)), u.keyButtons(widget.HighImportance, u.backToKeys, u.newKeyFits, u.createKey))
}

func (u *ui) onCreateKey() { u.approveKey(u.newKeyFits, u.createKey) }

// newKeyFits: the new key's label and address can be stored; said when not.
func (u *ui) newKeyFits() bool {
	return u.fits(strings.TrimSpace(u.keyName.Text), strings.TrimSpace(u.keyAddr.Text), schemeOf(u.keyType.Selected) != nil)
}

// createKey makes a key of the type chosen in the HEM, its description one
// the search looks for, then reads its public key.
func (u *ui) createKey(pass []byte) {
	name, addr, scheme := strings.TrimSpace(u.keyName.Text), strings.TrimSpace(u.keyAddr.Text), schemeOf(u.keyType.Selected)
	if u.busy || u.ks == nil || !u.newKeyFits() {
		return
	}
	ks := u.ks
	if len(pass) > 0 {
		ks.pass = pass
	}
	u.busy, u.message = true, "Making the key in the HEM..."
	if len(ks.pass) == 0 && ks.phone {
		u.message += " Approve on your phone."
	}
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), keysTimeout)
		defer cancel()
		k, err := ks.create(ctx, name, addr, scheme)
		warn := ""
		if errors.Is(err, errNoLinkBack) {
			log.Printf("hem-ssh-agent-gui: %v", err)
			warn, err = upperFirst(errNoLinkBack.Error())+".", nil
		}
		if err == nil {
			one := []hemKey{k}
			if _, err = ks.complete(ctx, one); err == nil {
				k = one[0]
			}
		}
		fyne.Do(func() {
			if u.ks != ks {
				return
			}
			u.busy = false
			if err != nil {
				ks.refused(err)
				u.say("Key not made: " + keysError(err))
				return
			}
			u.hemKeys = append(u.hemKeys, k)
			sort.SliceStable(u.hemKeys, func(i, j int) bool { return u.hemKeys[i].Label < u.hemKeys[j].Label })
			u.ticked[k.KID] = true
			u.created = &k
			u.page, u.message = pageCreated, warn
			u.renderWindow()
		})
	}()
}

// --- Key created ---

func (u *ui) createdPage() fyne.CanvasObject {
	k := u.created
	if k == nil {
		return frame(layout.NewSpacer(), u.buttons(nil, primary("Done", func() { u.page = pageKeys; u.renderWindow() })))
	}
	ok := widget.NewIcon(theme.NewSuccessThemedResource(theme.ConfirmIcon()))
	head := container.NewBorder(nil, nil, ok, nil,
		container.New(layout.NewCustomPaddedVBoxLayout(-10),
			wrapped(bold("\""+oneLine(k.Label)+"\" is ready")),
			muted("Ticked in the list - Use keys serves it.")))
	line, err := opensshLine(*k)
	if err != nil {
		line = "(public key not read)"
	}
	pub := widget.NewLabelWithStyle(line, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	pub.Wrapping = fyne.TextWrapBreak
	pub.SizeName = theme.SizeNameCaptionText
	var shown fyne.CanvasObject = pub
	if k.pqc() && err == nil {
		// 1.8 or 3.6 kB: one line of it, and Copy for the whole.
		pub.Wrapping, pub.Truncation = fyne.TextWrapOff, fyne.TextTruncateEllipsis
		shown = vbox(pub, muted(fmt.Sprintf("%d characters - Copy takes the whole key.", len(line))))
	}
	where := muted("GitHub: Settings > SSH and GPG keys > New SSH key - paste it as an Authentication key and again as a Signing key.")
	if k.pqc() {
		where = muted("For OpenSSH 10.6 or newer, on the server and on this computer. Hosting services may not take post-quantum keys yet.")
		if k.scheme() == pqc87 {
			where = muted("For OpenSSH 10.7 or newer, on the server and on this computer. Hosting services may not take post-quantum keys yet.")
		}
	}
	body := vbox(head, widget.NewSeparator(), bold("Public key"), widget.NewCard("", "", shown),
		container.NewHBox(u.copyButton(*k)), where)
	return frame(container.NewVScroll(body), u.buttons(nil, primary("Done", func() {
		u.page, u.message = pageKeys, ""
		u.renderWindow()
	})))
}
