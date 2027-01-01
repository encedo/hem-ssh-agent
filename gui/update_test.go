package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func TestLatestRelease(t *testing.T) {
	for location, want := range map[string]string{
		"/encedo/hem-ssh-agent/releases/tag/v0.12.3":      "0.12.3",
		"/encedo/hem-ssh-agent/releases":                  "", // none published
		"/encedo/hem-ssh-agent/releases/tag/v1.0.0-rc1":   "",
		"/encedo/hem-ssh-agent/releases/tag/v1.0.$(calc)": "",
		"": "",
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodHead || r.URL.Path != "/releases/latest" {
				t.Errorf("asked for %s %s", r.Method, r.URL.Path)
			}
			if location != "" {
				w.Header().Set("Location", location)
				w.WriteHeader(http.StatusFound)
			}
		}))
		got, err := latestRelease(context.Background(), s.URL)
		s.Close()
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v; want %q", location, got, err, want)
		}
	}
}

func TestNewerThan(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.11.0", "0.10.0", true}, {"0.10.0", "0.9.0", true}, {"1.0.0", "0.99.9", true},
		{"0.5.1", "0.5.0+67f1812", true}, {"0.5.0", "0.5.0+67f1812-dirty", false}, {"0.4.9", "0.5.0", false},
	} {
		if got := newerThan(c.a, c.b); got != c.want {
			t.Errorf("%s newer than %s: %v", c.a, c.b, got)
		}
	}
}

// Asked of GitHub only when the person wants it, once a day, and said.
func TestNewVersion(t *testing.T) {
	u := &ui{app: test.NewApp()}
	u.build()
	u.last, u.seen = Status{State: "ready", Auth: "password", URL: "https://h"}, true
	asked := make(chan bool, 10)
	u.latest = func(context.Context) (string, error) { asked <- true; return "", errors.New("no network") }
	u.checkVersion()
	if u.checking {
		t.Fatal("on without being asked for")
	}
	u.setUpdates(true)
	<-asked
	u.checking = true // its answer, given here by hand
	said := &fyne.Notification{Title: windowTitle + ": Version 99.0.0 is available", Content: "Open the window for the download."}
	test.AssertNotificationSent(t, said, func() { u.versionAnswer("99.0.0", nil) })
	if u.newer != "99.0.0" || u.newerLink(fyne.TextAlignLeading) == nil {
		t.Fatalf("newer %q", u.newer)
	}
	u.checkVersion()
	if u.checking {
		t.Error("asked twice in a day")
	}
	// No answer changes nothing and is asked again.
	u.checked = time.Time{}
	u.versionAnswer("", errors.New("no network"))
	if u.newer != "99.0.0" || !u.checked.IsZero() {
		t.Error("no answer was taken as one")
	}
	// A sign waits: shown in the window, said later.
	u.last.Pending = &Pending{Note: "sign", Since: 1}
	test.AssertNotificationSent(t, nil, func() { u.versionAnswer("99.0.0", nil) })
	if u.newer == "" || !u.checked.IsZero() {
		t.Error("while a sign waits")
	}
	u.last.Pending = nil
	test.AssertNotificationSent(t, nil, func() { u.versionAnswer("0.0.1", nil) })
	if u.newer != "" {
		t.Error("an older release")
	}
	u.setUpdates(false)
	test.AssertNotificationSent(t, nil, func() { u.versionAnswer("99.0.0", nil) })
	if u.newer != "" {
		t.Error("turned off while GitHub was asked")
	}
}

// The question comes once, to a window the person opened, when it is set up
// and nothing waits.
func TestAskUpdates(t *testing.T) {
	u := &ui{app: test.NewApp()}
	u.build()
	u.latest = func(context.Context) (string, error) { return "", errors.New("no network") }
	up := func() bool { return u.win.Canvas().Overlays().Top() != nil }
	u.last, u.seen = Status{State: "ready", Auth: "password", URL: "https://h"}, true
	u.renderWindow()
	if up() {
		t.Fatal("asked in a window not opened by the person")
	}
	u.askDue = true
	u.last.State = "unconfigured"
	u.renderWindow()
	u.last = Status{State: "waiting", Auth: "password", URL: "https://h", Pending: &Pending{Since: 1, Password: true}}
	u.renderWindow()
	if up() {
		t.Fatal("asked while something else goes on")
	}
	u.last = Status{State: "ready", Auth: "password", URL: "https://h"}
	u.renderWindow()
	if !up() || u.wantsUpdates() {
		t.Fatal("not asked")
	}
	var yes *widget.Button
	for _, o := range test.LaidOutObjects(u.win.Canvas().Overlays().Top()) {
		if b, ok := o.(*widget.Button); ok && b.Text == "Yes" {
			yes = b
		}
	}
	test.Tap(yes)
	if up() || !u.wantsUpdates() {
		t.Fatal("Yes did not turn it on")
	}
	u.askDue = true
	u.renderWindow()
	if up() {
		t.Error("asked again")
	}
}
