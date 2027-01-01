package main

// A newer version: looked up at GitHub once a day when the person wants it,
// said at the tray icon and in the window. The download and the installing are
// the person's. As Encedo Bridge's.

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const (
	// prefUpdates: look for a new version. Off until the person turns it on:
	// GitHub then sees this computer's address.
	prefUpdates = "check_updates"
	// prefUpdatesAsked: the question was answered (or the box in Settings used).
	prefUpdatesAsked = "check_updates_asked"

	checkEvery = 24 * time.Hour

	project = "https://github.com/encedo/hem-ssh-agent"
)

// updates: what is known about a newer version (UI goroutine only).
type updates struct {
	latest   func(context.Context) (string, error) // nil: GitHub; a test stands in for it
	newer    string                                // the version that is there, "" when this is the newest
	checked  time.Time                             // the last answer
	checking bool
	// askDue: the person opened the window, so the question may be put once the
	// status page is there; never over an unlock or a sign that waits.
	askDue bool
}

// Nothing but digits and dots gets through: the number goes into a
// notification, which on Windows is a script (notify.go).
var released = regexp.MustCompile(`/releases/tag/v(\d{1,5}\.\d{1,5}\.\d{1,5})$`)

// latestRelease asks GitHub for the newest published release, neither a draft
// nor a pre-release. The answer is a redirect to its page.
func latestRelease(ctx context.Context, project string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, project+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	c := http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	m := released.FindStringSubmatch(resp.Header.Get("Location"))
	if m == nil {
		return "", fmt.Errorf("GitHub did not name a release (HTTP %d)", resp.StatusCode)
	}
	return m[1], nil
}

// newerThan: release a is newer than build b (<version>[+<commit>]).
func newerThan(a, b string) bool {
	b, _, _ = strings.Cut(b, "+")
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, _ := strconv.Atoi(as[i])
		y, _ := strconv.Atoi(bs[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// watchVersion looks soon after the start, then every hour whether a day has
// passed: one long wait would stand still while the computer sleeps. Without an
// answer it asks again in an hour.
func (u *ui) watchVersion() {
	for wait := 10 * time.Second; ; wait = time.Hour {
		time.Sleep(wait)
		u.do(u.checkVersion)
	}
}

// checkVersion asks for the newest version when it is time to, and says so
// when it is newer than this one: once a day, until it is installed.
func (u *ui) checkVersion() {
	if !u.wantsUpdates() || u.checking || time.Since(u.checked) < checkEvery {
		return
	}
	u.checking = true
	latest := u.latest
	if latest == nil {
		latest = func(ctx context.Context) (string, error) { return latestRelease(ctx, project) }
	}
	go func() {
		v, err := latest(context.Background())
		u.do(func() { u.versionAnswer(v, err) })
	}()
}

func (u *ui) versionAnswer(v string, err error) {
	u.checking = false
	switch {
	case !u.wantsUpdates(): // turned off meanwhile
		return
	case err != nil:
		log.Printf("hem-ssh-agent-gui: no answer about a new version: %v", err)
		return
	}
	u.newer = ""
	if newerThan(v, version) {
		u.newer = v
	}
	// While a sign waits its notification stays: said in an hour instead.
	if s, _, _ := u.snapshot(); u.newer == "" || s.Pending == nil {
		u.checked = time.Now().Round(0) // by the clock on the wall, which goes on during sleep
		if u.newer != "" {
			u.notify("Version "+v+" is available", "Open the window for the download.")
		}
	}
	u.renderWindow()
}

func (u *ui) wantsUpdates() bool { return u.app.Preferences().Bool(prefUpdates) }

func (u *ui) setUpdates(on bool) {
	u.app.Preferences().SetBool(prefUpdates, on)
	u.app.Preferences().SetBool(prefUpdatesAsked, true)
	u.newer, u.checked = "", time.Time{}
	u.checkVersion()
}

// askUpdates puts the question once: on the status page of a window the person
// opened, set up, with nothing else going on.
func (u *ui) askUpdates() {
	s, seen, _ := u.snapshot()
	if !u.askDue || u.page != pageStatus || !seen || s.State == "unconfigured" || s.Pending != nil ||
		u.busy || u.passOK != nil {
		return
	}
	if o := u.win.Canvas().Overlays().Top(); o != nil && o.Visible() { // a modal or a menu is open
		return
	}
	u.askDue = false
	if u.app.Preferences().Bool(prefUpdatesAsked) {
		return
	}
	text := centred(widget.NewLabel("Once a day this window can ask GitHub for the latest version. " +
		"GitHub then sees this computer's IP address. Nothing is installed by itself."))
	text.Wrapping = fyne.TextWrapWord
	var pop *widget.PopUp
	answer := func(on bool) func() {
		return func() {
			pop.Hide()
			u.setUpdates(on)
		}
	}
	pop = u.modal(theme.DownloadIcon(), "Look for new versions?", []fyne.CanvasObject{text},
		widget.NewButton("No", answer(false)), primary("Yes", answer(true)))
	pop.Show()
}

// newerLink leads to the download of the newer version; nil when there is none.
func (u *ui) newerLink(align fyne.TextAlign) *widget.Hyperlink {
	if u.newer == "" {
		return nil
	}
	page, err := url.Parse(project + "/releases/tag/v" + u.newer)
	if err != nil {
		return nil
	}
	return widget.NewHyperlinkWithStyle("Version "+u.newer+" is available", page, align, fyne.TextStyle{})
}
