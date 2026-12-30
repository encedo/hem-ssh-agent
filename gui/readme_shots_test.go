package main

// The README's pictures (docs/screenshots): the window on demo data, light
// theme (owner, 2026-12-16), at twice the scale. Skipped unless README_SHOTS is set:
//
//	README_SHOTS=../docs/screenshots go test -tags migrated_fynedo -run TestReadmeShots .

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/software"
	"fyne.io/fyne/v2/test"
)

func TestReadmeShots(t *testing.T) {
	dir := os.Getenv("README_SHOTS")
	if dir == "" {
		t.Skip("README_SHOTS not set")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		name    string
		variant variantChoice
	}{{"", variantLight}} {
		a := test.NewApp()
		a.Settings().SetTheme(encedoTheme{variant: v.variant})
		u := &ui{app: a}
		u.build()
		u.win.Resize(fyne.NewSize(winW, winH))
		if c, ok := u.win.Canvas().(software.WindowlessCanvas); ok {
			c.SetScale(2)
		}
		shot := func(name string) {
			f, err := os.Create(filepath.Join(dir, name+v.name+".png"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := png.Encode(f, u.win.Canvas().Capture()); err != nil {
				t.Fatal(err)
			}
		}
		url := "https://my.ence.do"
		ed := bytes.Repeat([]byte{0x5a}, 32)
		laptop := hemKey{KID: "4f1d2c7a9e0b3c5d6e7f8a9b0c1d2e3f", Label: "laptop", PubKey: ed}
		pq := hemKey{KID: "9a8b7c6d5e4f30211203f4e5d6c7b8a9", Label: "prod servers", PubKey: bytes.Repeat([]byte{0x3c}, mldsa44PK),
			KID2: "11223344556677889900aabbccddeeff", PubKey2: bytes.Repeat([]byte{0x7e}, 32), Addr: "deploy@prod.example.com"}
		strong := hemKey{KID: "5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f", Label: "root servers", PubKey: bytes.Repeat([]byte{0x4b}, pqc87.dsaPK),
			KID2: "00ffeeddccbbaa998877665544332211", PubKey2: bytes.Repeat([]byte{0x02}, 97), Addr: "root@core.example.com", Scheme: pqc87}
		line := func(k hemKey) string { l, _ := opensshLine(k); return l }

		// Status: ready, approved on the phone, three keys.
		u.last, u.seen = Status{State: "ready", Auth: "remote+password", URL: url, Chosen: "chosen.toml", Source: "phone",
			ExpiresAt: time.Now().Add(14 * time.Minute).Unix(),
			Keys: []KeyInfo{{Kid: laptop.KID, Comment: laptop.Label, Public: line(laptop)},
				{Kid: pq.KID, Kid2: pq.KID2, Comment: pq.Label, Public: line(pq)},
				{Kid: strong.KID, Kid2: strong.KID2, Comment: strong.Label, Public: line(strong)}}}, true
		u.sshKnown, u.sshUses = true, true
		u.go2(pageStatus)
		shot("status")

		// The keys of the HEM.
		u.ks, u.ksAddr = newKeySession(url, nil, true), url
		u.hemKeys = []hemKey{laptop, pq, strong, {KID: "0b0c0d0e0f101112131415161718191a", Label: "git signing", PubKey: bytes.Repeat([]byte{0x21}, 32)}}
		u.ticked = map[string]bool{laptop.KID: true, pq.KID: true, strong.KID: true}
		u.page, u.message = pageKeys, ""
		u.renderWindow()
		shot("keys")

		// A new post-quantum key.
		u.phones, u.phonesAddr, u.phoneNames = pairYes, url, "My phone (Android)"
		u.keyName.SetText("root servers")
		u.keyType.SetSelected(pqc87.name)
		u.keyAddr.SetText("root@core.example.com")
		u.page = pageNewKey
		u.renderWindow()
		shot("new-key")

		// ssh asks to sign while the agent has no token: the phone is asked.
		u.last.State, u.last.ExpiresAt, u.last.Source = "waiting", 0, ""
		u.last.Pending = &Pending{Note: "SSH Agent · ssh login as deploy · prod servers · laptop",
			Since: time.Now().Unix(), Until: time.Now().Add(78 * time.Second).Unix()}
		u.endKeys()
		u.go2(pageStatus)
		shot("phone")
		u.hidePhoneWait(u.agentWait)
		u.endKeys()
	}
}
