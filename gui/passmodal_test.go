package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	hem "github.com/encedo/hem-sdk-go"
)

// The password modal of the key pages: asked for only when it is needed,
// the page's fields checked first, what was typed gone afterwards.
func TestPasswordModal(t *testing.T) {
	u := &ui{app: test.NewApp()}
	u.build()
	u.last, u.seen = Status{State: "ready", Auth: "remote+password", URL: "https://h"}, true
	u.ks = newKeySession("https://h", nil, true)
	u.page = pageNewKey
	var got [][]byte
	act := func(p []byte) { got = append(got, p) }

	u.approveKey(func() bool { return false }, act)
	if u.passOK != nil || len(got) != 0 {
		t.Fatal("asked although the fields do not fit")
	}
	u.approveKey(func() bool { return true }, act)
	if u.passOK == nil {
		t.Fatal("no modal")
	}
	u.submit() // Enter with nothing typed
	if u.passOK == nil || len(got) != 0 {
		t.Fatal("an empty password went through")
	}
	u.pass.SetText("secret")
	u.submit()
	if u.passOK != nil || u.pass.Text != "" || len(got) != 1 || string(got[0]) != "secret" {
		t.Fatalf("after Enter: %q, field %q", got, u.pass.Text)
	}
	// A paired phone is asked first, without the password.
	u.ksAddr, u.phonesAddr, u.phones = "https://h", "https://h", pairYes
	u.approveKey(func() bool { return true }, act)
	if u.passOK != nil || len(got) != 2 || got[1] != nil {
		t.Fatal("the password asked for although a phone is paired")
	}
	got, u.phones = got[:1], pairNone
	// The session knows the password: not asked again, until the HEM refuses it.
	u.ks.pass = []byte("secret")
	u.approveKey(func() bool { return true }, act)
	if u.passOK != nil || len(got) != 2 || got[1] != nil {
		t.Fatal("asked although the session has it")
	}
	u.ks.refused(errors.New("network"))
	if u.ks.pass == nil {
		t.Fatal("forgotten for another error")
	}
	u.ks.refused(&hem.HemError{Status: 401})
	if u.ks.pass != nil {
		t.Fatal("a refused password is kept")
	}
}

// Use password in the phone wait of the keys flow: the phone is no longer
// asked, and the same action goes on with the password.
func TestPhoneWaitUsePassword(t *testing.T) {
	phone := func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }
	password := func() (string, error) { return "by password", nil }
	for _, c := range []struct {
		name         string
		press, typed bool
		tok          string
		err          error
	}{
		{"typed", true, true, "by password", nil},
		{"password cancelled", true, false, "", errCancelled},
		{"cancel", false, true, "", errCancelled},
	} {
		hidden, asked := false, false
		k := &keySession{phone: true}
		k.wait = func(cancel, usePass func()) func() {
			if c.press {
				usePass()
			} else {
				cancel()
			}
			return func() { hidden = true }
		}
		k.askPass = func(context.Context) bool { asked = true; return c.typed }
		tok, err := k.byPhone(context.Background(), phone, password)
		if tok != c.tok || !errors.Is(err, c.err) || !hidden || asked != c.press {
			t.Errorf("%s: %q, %v, hidden %v, asked %v", c.name, tok, err, hidden, asked)
		}
	}
	// An approval that came first counts.
	k := &keySession{wait: func(_, usePass func()) func() { usePass(); return func() {} }}
	if tok, err := k.byPhone(context.Background(), func(context.Context) (string, error) { return "by phone", nil }, password); tok != "by phone" || err != nil {
		t.Errorf("approved: %q, %v", tok, err)
	}
}

// The same in the window: the buttons themselves.
func TestPhoneWaitButtons(t *testing.T) {
	for _, auth := range []string{"remote+password", "remote"} {
		u := &ui{app: newThreadedApp(t)}
		fyne.DoAndWait(u.build)
		u.last, u.seen = Status{State: "ready", Auth: auth, URL: "https://h"}, true
		ks := newKeySession("https://h", nil, true)
		ks.wait, ks.askPass = u.windowPhoneWait, u.windowAskPass(ks)
		u.ks = ks
		press := func(name string) (pressed bool) {
			fyne.DoAndWait(func() {
				top := u.win.Canvas().Overlays().Top()
				if top == nil {
					return
				}
				for _, o := range test.LaidOutObjects(top) {
					if b, ok := o.(*widget.Button); ok && b.Text == name {
						test.Tap(b)
						pressed = true
						return
					}
				}
			})
			return pressed
		}
		asking, end := make(chan struct{}), make(chan error, 1)
		go func() {
			_, err := ks.byPhone(context.Background(), func(ctx context.Context) (string, error) {
				close(asking)
				<-ctx.Done()
				return "", ctx.Err()
			}, func() (string, error) { return "", nil })
			end <- err
		}()
		<-asking
		if got := press("Use password"); got != (auth == "remote+password") {
			t.Fatalf("%s: Use password there: %v", auth, got)
		} else if !got {
			if !press("Cancel") || !errors.Is(<-end, errCancelled) {
				t.Fatal("Cancel")
			}
			continue
		}
		for i, up := 0, false; !up && i < 200; i++ {
			time.Sleep(10 * time.Millisecond)
			fyne.DoAndWait(func() { up = u.passOK != nil })
		}
		fyne.DoAndWait(func() { u.pass.SetText("secret") })
		if !press("Approve") {
			t.Fatal("no password modal")
		}
		err, left := <-end, false
		fyne.DoAndWait(func() { left = u.win.Canvas().Overlays().Top() != nil })
		if err != nil || string(ks.pass) != "secret" || left {
			t.Fatalf("%v, pass %q, a modal left: %v", err, ks.pass, left)
		}
	}
}

// Unlock without a page of its own: the password's modal, gone once
// unlocked another way; a paired phone is asked instead.
func TestUnlockAsks(t *testing.T) {
	u := &ui{app: test.NewApp(), control: "/nonexistent/hsa-test"}
	u.build()
	u.last, u.seen = Status{State: "locked", Auth: "password", URL: "https://h"}, true
	u.onUnlock()
	if u.passOK == nil || !u.unlocking {
		t.Fatal("no modal")
	}
	u.passCancel()
	if u.passOK != nil || u.unlocking || u.win.Canvas().Overlays().Top() != nil {
		t.Fatal("Cancel left the modal")
	}
	u.onUnlock()
	u.last.State = "ready" // ssh-add -X meanwhile
	u.renderWindow()
	if u.passOK != nil || u.win.Canvas().Overlays().Top() != nil {
		t.Fatal("the modal stays although unlocked")
	}
	u.last = Status{State: "ready", Auth: "remote+password", URL: "https://h"}
	u.phonesAddr, u.phones = "https://h", pairYes
	u.onUnlock()
	if u.passOK != nil {
		t.Fatal("the password asked for although a phone is paired")
	}
	// Use password, or a sign that waits for the password: opening asks.
	u.last.Pending = &Pending{Since: 1, Password: true}
	u.open(pageStatus)
	if u.passOK == nil {
		t.Fatal("a sign waits for the password, not asked for")
	}
	u.passHide()
}

// The tray's struck-through key: the next sign needs an approval first.
func TestLocked(t *testing.T) {
	for _, c := range []struct {
		s    Status
		down string
		want bool
	}{
		{Status{State: "locked", Auth: "password"}, "", true},
		{Status{State: "ready", Auth: "password"}, "", false},
		{Status{State: "ready", Auth: "remote+password"}, "", true}, // the phone is asked
		{Status{State: "waiting", Auth: "remote"}, "", true},
		{Status{State: "ready", Auth: "remote", ExpiresAt: 1 << 40}, "", false},
		{Status{State: "ready", Auth: "remote+password", Kept: true}, "", false},
		{Status{State: "ready", Auth: "remote", ExpiresAt: 1 << 40}, "not running", true},
		{Status{State: "unconfigured"}, "", true},
	} {
		u := &ui{last: c.s, seen: true, down: c.down}
		if got := u.locked(); got != c.want {
			t.Errorf("%+v %q: %v", c.s, c.down, got)
		}
	}
}

// One lifetime everywhere: Settings, Unlock, the phone.
func TestSavedLifetime(t *testing.T) {
	u := &ui{app: test.NewApp()}
	if got := u.savedLifetime(Status{Auth: "remote"}); got != defaultTTL {
		t.Errorf("none chosen: %d", got)
	}
	if got := u.savedLifetime(Status{Auth: "password", TTL: 3600}); got != 3600 {
		t.Errorf("an hour: %d", got)
	}
	u.app.Preferences().SetInt(prefKeepFor, untilLock)
	for _, c := range []struct {
		s    Status
		want int
	}{
		{Status{Auth: "remote+password", TTL: maxTTL}, untilLock},
		{Status{Auth: "remote", TTL: maxTTL}, maxTTL},           // the phone alone cannot
		{Status{Auth: "password", TTL: 60, TTLFixed: true}, 60}, // the configuration wins
	} {
		if got := u.savedLifetime(c.s); got != c.want {
			t.Errorf("%+v: %d, want %d", c.s, got, c.want)
		}
	}
	if tokenTTL(untilLock) != maxTTL || tokenTTL(300) != 300 {
		t.Error("tokenTTL")
	}
}

// The keys list asks for the password over itself: what was ticked stays,
// Cancel goes back to the list, and leaving the keys closes the modal.
func TestKeysPassword(t *testing.T) {
	u := &ui{app: test.NewApp()}
	u.build()
	u.last, u.seen = Status{State: "locked", Auth: "password", URL: "https://h"}, true
	ks := newKeySession("https://h", nil, false)
	u.ks, u.ksAddr, u.page = ks, "https://h", pageKeys
	u.hemKeys = []hemKey{{KID: "01", Label: "a"}}
	u.ticked["01"] = true
	retried, cancelled := 0, 0
	ask := func() { u.keysPassword("", func() { retried++ }, func() { cancelled++ }) }
	ask()
	if u.passOK == nil || u.page != pageKeys {
		t.Fatal("no modal over the keys")
	}
	u.passCancel()
	if cancelled != 1 || retried != 0 || !u.ticked["01"] || u.page != pageKeys || u.passOK != nil {
		t.Fatal("Cancel lost the list")
	}
	ask()
	u.pass.SetText("secret")
	u.submit()
	if retried != 1 || string(ks.pass) != "secret" || !u.ticked["01"] {
		t.Fatal("not gone on with the password")
	}
	ask()
	u.go2(pageStatus)
	if u.passOK != nil || cancelled != 1 || u.win.Canvas().Overlays().Top() != nil {
		t.Fatal("the modal outlived the keys")
	}
}

// A HEM that lists nothing without a login: a wrong password asks again,
// Cancel leaves the keys.
func TestSearchAsksAgain(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/api/auth/token" {
			spk := base64.StdEncoding.EncodeToString(append([]byte{9}, make([]byte, 31)...))
			_, _ = io.WriteString(w, `{"eid":"e","spk":"`+spk+`","jti":"j","exp":4000000000,"lbl":"l"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer s.Close()
	u := &ui{app: newThreadedApp(t)}
	fyne.DoAndWait(u.build)
	u.last, u.seen = Status{State: "locked", Auth: "password", AuthFixed: true, URL: s.URL}, true
	asked := func() bool {
		for range 200 {
			up := false
			fyne.DoAndWait(func() { up = u.passOK != nil })
			if up {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	fyne.DoAndWait(func() { u.openKeys(s.URL, false) })
	if !asked() {
		t.Fatal("not asked")
	}
	fyne.DoAndWait(func() {
		u.ks.c = hem.NewClient(s.URL, hem.Config{DisableTokenCache: true, AllowPlainHTTPLogin: true}) // the fake is http
		u.pass.SetText("wrong")
		u.submit()
	})
	if !asked() {
		t.Fatal("not asked again")
	}
	fyne.DoAndWait(func() {
		if u.message != "Keys not listed: Wrong password - check it and try again." {
			t.Error("does not say why")
		}
		u.passCancel()
		if u.page != pageStatus || u.ks != nil {
			t.Error("Cancel stays in the keys")
		}
	})
}
