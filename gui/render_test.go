package main

import (
	"time"

	"bytes"
	"fyne.io/fyne/v2/widget"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
)

// Pictures of the pages, light theme, for a look by eye. Skipped unless
// RENDER_DIR is set: go test -tags migrated_fynedo -run TestRenderPages .
func TestRenderPages(t *testing.T) {
	dir := os.Getenv("RENDER_DIR")
	if dir == "" {
		t.Skip("RENDER_DIR not set")
	}
	a := test.NewApp()
	a.Settings().SetTheme(encedoTheme{variant: variantLight})
	u := &ui{app: a}
	u.build()
	u.win.Resize(fyne.NewSize(winW, winH))
	u.last, u.seen = Status{State: "locked", Auth: "remote+password", TTL: 900, URL: "https://my.ence.do", Chosen: "chosen.toml"}, true
	for name, p := range map[string]pairing{"settings-paired": pairYes, "settings-nophone": pairNone} {
		u.phones, u.phonesAddr = p, u.last.URL // known: not asked again
		u.go2(pageStatus)
		u.go2(pageSettings)
		f, err := os.Create(filepath.Join(dir, name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		if err := png.Encode(f, u.win.Canvas().Capture()); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	shot := func(name string) {
		f, err := os.Create(filepath.Join(dir, name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := png.Encode(f, u.win.Canvas().Capture()); err != nil {
			t.Fatal(err)
		}
	}
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test2"
	u.last = Status{State: "ready", Auth: "remote+password", URL: u.last.URL, Chosen: "chosen.toml", Source: "phone", ExpiresAt: 1 << 40,
		Keys: []KeyInfo{{Kid: "01", Comment: "pve", Public: pub}, {Kid: "02", Comment: "test2", Public: pub}}}
	u.sshKnown, u.sshUses = true, false
	u.go2(pageSettings)
	u.page = pageStatus
	u.renderWindow()
	shot("status-ready-nossh")
	u.sshUses = true
	u.renderWindow()
	shot("status-ready-ssh")
	u.last.State, u.last.ExpiresAt, u.last.Source = "locked", 0, ""
	u.renderWindow()
	shot("status-locked")
	u.last.Last = &Last{Note: "SSH Agent · ssh login as ubuntu · test2 · Macmini", Result: "no_route"}
	u.renderWindow()
	// The real driver lays out again once wrapped text knows its height.
	u.win.Resize(fyne.NewSize(winW+1, winH))
	u.win.Resize(fyne.NewSize(winW, winH))
	shot("status-no-route")
	u.last.Last = nil
	u.go2(pageKeys)
	u.hemKeys, u.message = []hemKey{}, "Keys not listed: "+noRouteShort
	u.renderWindow()
	shot("keys-no-route")
	u.message = ""
	u.go2(pageSettings)
	// The message sits beside the buttons: the page keeps its height.
	u.message = "Saved."
	u.renderWindow()
	shot("settings-saved")
	u.message = "Saved, but the agent did not take it: the control channel did not answer in time."
	u.renderWindow()
	shot("settings-long-message")
	u.go2(pageTestPhone)
	u.message = "Sent. The phone should show 1234 5678."
	u.renderWindow()
	shot("test-phone")
	u.message = ""
	u.onTestPhone()
	shot("test-phone-password")
	u.passHide()
	// The keys flow with a post-quantum pair.
	ed := bytes.Repeat([]byte{9}, 32)
	pq := hemKey{KID: "39697d0882ee3ce50c9c0380f97aef8d", Label: "laptop PQ", PubKey: bytes.Repeat([]byte{7}, mldsa44PK),
		KID2: "af6c0dc2ccf97d2f691561620496cd1c", PubKey2: ed, Addr: "git@example.com"}
	u.ks, u.ksAddr = newKeySession(u.last.URL, nil, true), u.last.URL
	u.hemKeys = []hemKey{{KID: "0123456789abcdef0123456789abcdef", Label: "laptop 2026", PubKey: ed}, pq}
	u.ticked = map[string]bool{pq.KID: true}
	u.message = ""
	u.page = pageKeys
	u.renderWindow()
	shot("keys-pqc")
	u.keysPassword("", func() {}, func() {})
	shot("keys-password")
	u.passHide()
	u.keyName.SetText("laptop PQ")
	u.keyAddr.SetText("git@example.com")
	u.keyType.SetSelected(pqcName)
	u.phones, u.phonesAddr = pairYes, u.ksAddr
	u.page = pageNewKey
	u.renderWindow()
	shot("new-key")
	u.phones = pairNone // else the phone is asked
	u.onCreateKey()     // the password, in its modal
	shot("new-key-password")
	u.passHide()
	u.last.State, u.last.ExpiresAt = "locked", 0
	u.phones, u.phonesAddr = pairYes, u.last.URL
	u.go2(pageStatus)
	u.askUnlock()
	shot("unlock")
	u.passHide()
	u.page = pageNewKey
	u.message = "Key not made: the HEM does not allow this with that login."
	u.renderWindow()
	shot("new-key-message")
	u.message = ""
	w := u.showPhoneWait(u.last.URL, time.Now().Add(83*time.Second), func() {}, widget.NewButton("Use password", nil))
	shot("phone-wait")
	u.hidePhoneWait(w)
	u.created = &pq
	u.page = pageCreated
	u.renderWindow()
	shot("created-pqc")
	u.ks, u.ksAddr = newKeySession(u.last.URL, nil, true), u.last.URL
	u.hemKeys = []hemKey{{KID: "0123456789abcdef0123456789abcdef", Label: "laptop 2026", PubKey: ed}, pq}
	u.phones, u.phonesAddr = pairYes, u.last.URL
	u.page = pageKeys
	u.renderWindow()
	u.openEditKey(pq)
	shot("edit-key")
	u.openDeleteKey(pq)
	shot("delete-key")
	u.page = pageKeys
	u.renderWindow()
	test.TapCanvas(u.win.Canvas(), fyne.NewPos(winW-60, 150)) // the second row's Key menu
	shot("key-menu")
	if o := u.win.Canvas().Overlays().Top(); o != nil {
		o.Hide()
	}
	u.last.State, u.last.Keys = "ready", []KeyInfo{{Kid: pq.KID, Kid2: pq.KID2, Comment: pq.Label, Public: func() string { l, _ := opensshLine(pq); return l }()}}
	u.go2(pageStatus)
	shot("status-pqc")
	u.missing, u.checkedFor = map[string]bool{pq.KID: true}, servedSig(u.last)
	u.renderWindow()
	shot("status-missing")
	u.missing = nil
	u.newer = "0.9.0"
	u.renderWindow()
	shot("status-new-version")
	u.about()
	shot("about-new-version")
	u.win.Canvas().Overlays().Top().Hide()
	u.askDue, u.busy = true, false
	u.renderWindow()
	shot("ask-updates")
}
