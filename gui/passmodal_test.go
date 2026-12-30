package main

import (
	"errors"
	"testing"

	"fyne.io/fyne/v2/test"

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

	u.approveKey("Create key", func() bool { return false }, act)
	if u.passOK != nil || len(got) != 0 {
		t.Fatal("asked although the fields do not fit")
	}
	u.approveKey("Create key", func() bool { return true }, act)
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
	// The session knows the password: not asked again, until the HEM refuses it.
	u.ks.pass = []byte("secret")
	u.approveKey("Create key", func() bool { return true }, act)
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
