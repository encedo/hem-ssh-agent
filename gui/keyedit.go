package main

// Edit and Delete of a key in the keys flow (owner, 2026-12-16): its label
// and address (the type stays), or the key gone from the HEM - a pair's two
// keys. Both ask for the HEM's approval as New SSH key does; a key the agent
// serves is changed in chosen.toml too and the agent reloads it.

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (u *ui) openEditKey(k hemKey) {
	u.target = &k
	u.keyName.SetText(k.Label)
	u.keyAddr.SetText(k.Addr)
	u.go2(pageEditKey)
}

func (u *ui) openDeleteKey(k hemKey) {
	u.target = &k
	u.go2(pageDeleteKey)
}

// approveItems: the password field of a page that needs the HEM's
// approval, and the phone's way when a phone is paired (nil: none).
func (u *ui) approveItems(s Status, items [][2]fyne.CanvasObject, byPhone func()) ([][2]fyne.CanvasObject, func()) {
	if u.ks == nil || len(u.ks.pass) > 0 || !passwordAllowed(s) {
		return items, nil
	}
	items = append(items, [2]fyne.CanvasObject{layout.NewSpacer(), gap(theme.Padding() * 3)}, field("Password", u.pass, ""))
	if u.ks.phone && u.phonePaired(u.ksAddr) {
		return items, byPhone
	}
	return items, nil
}

func (u *ui) backToKeys() {
	u.target = nil
	u.page, u.message = pageKeys, ""
	u.renderWindow()
}

func (u *ui) editKeyPage(s Status) fyne.CanvasObject {
	k := u.target
	if k == nil {
		return frame(layout.NewSpacer(), u.buttons(nil, widget.NewButton("Back", u.backToKeys)))
	}
	kind := widget.NewSelect([]string{"ssh-ed25519", pqcName}, nil)
	kind.SetSelected(map[bool]string{false: "ssh-ed25519", true: pqcName}[k.pqc()])
	kind.Disable() // a key's type is what it is
	items := [][2]fyne.CanvasObject{
		field("Label", u.keyName, "Shown in the list and in ssh-add -l"),
		field("Type", kind, ""),
		field("Address", u.keyAddr, "Optional, [login@]host[:port]. Readable without a login."),
	}
	items, phone := u.approveItems(s, items, func() { u.saveKey(nil) })
	return frame(vbox(heading("Edit SSH key"), form(items...)), u.approveButtons(u.backToKeys, "Save", u.onSaveKey, phone))
}

func (u *ui) onSaveKey() {
	if u.passMissing() {
		return
	}
	u.saveKey(u.typedPass())
}

// passMissing: the page asks for the password and none is typed - said.
func (u *ui) passMissing() bool {
	s, _, _ := u.snapshot()
	if u.ks != nil && len(u.ks.pass) == 0 && passwordAllowed(s) && u.pass.Text == "" {
		u.say(humanError(errNoPassword))
		return true
	}
	return false
}

// typedPass: the password typed on a page that asks for one (nil: none
// asked, the session's or the phone).
func (u *ui) typedPass() []byte {
	s, _, _ := u.snapshot()
	if u.ks != nil && len(u.ks.pass) == 0 && passwordAllowed(s) && u.pass.Text != "" {
		return []byte(u.pass.Text)
	}
	return nil
}

func (u *ui) saveKey(pass []byte) {
	k := u.target
	label, addr := strings.TrimSpace(u.keyName.Text), strings.TrimSpace(u.keyAddr.Text)
	if k == nil || u.busy || u.ks == nil {
		return
	}
	if label == "" {
		u.say("Give the key a label.")
		return
	}
	if err := checkNewKey(label, addr, k.pqc()); err != nil {
		u.say(upperFirst(err.Error()) + ".")
		return
	}
	if label == k.Label && addr == k.Addr {
		u.backToKeys()
		return
	}
	u.run(pass, "Saving the key...", func(ctx context.Context, ks *keySession) error {
		return ks.update(ctx, *k, label, addr)
	}, func() string {
		old := *k
		k.Label, k.Addr = label, addr
		if i := slicesIndex(u.hemKeys, k.KID); i >= 0 {
			u.hemKeys[i] = *k
		}
		u.chosenChanged(func(f *chosenFile) bool {
			for i := range f.Keys {
				if strings.EqualFold(f.Keys[i].KID, k.KID) {
					if line, err := opensshLine(*k); err == nil {
						f.Keys[i].PubKey = line // its comment is the label
						return true
					}
				}
			}
			return false
		})
		return fmt.Sprintf("\"%s\" saved.", oneLine(old.Label))
	})
}

func (u *ui) deleteKeyPage(s Status) fyne.CanvasObject {
	k := u.target
	if k == nil {
		return frame(layout.NewSpacer(), u.buttons(nil, widget.NewButton("Back", u.backToKeys)))
	}
	what := "The key is deleted from the HEM for good: servers and git stop accepting it."
	if k.pqc() {
		what = "Both HEM keys of this post-quantum key are deleted for good: servers and git stop accepting it."
	}
	label := strings.TrimSpace(oneLine(k.Label))
	fp, _ := fingerprint(*k)
	items, phone := u.approveItems(s, nil, func() { u.deleteKey(nil) })
	body := vbox(heading("Delete \""+label+"\"?"), wrapped(widget.NewLabel(what)), muted(fp))
	if len(items) > 0 {
		body.Add(form(items...))
	}
	return frame(body, u.approveButtonsAs(widget.DangerImportance, u.backToKeys, "Delete", func() {
		if !u.passMissing() {
			u.deleteKey(u.typedPass())
		}
	}, phone))
}

func (u *ui) deleteKey(pass []byte) {
	k := u.target
	if k == nil || u.busy || u.ks == nil {
		return
	}
	u.run(pass, "Deleting the key...", func(ctx context.Context, ks *keySession) error {
		return ks.remove(ctx, *k)
	}, func() string {
		u.hemKeys = slices.DeleteFunc(u.hemKeys, func(h hemKey) bool { return h.KID == k.KID })
		delete(u.ticked, k.KID)
		u.chosenChanged(func(f *chosenFile) bool {
			n := len(f.Keys)
			f.Keys = slices.DeleteFunc(f.Keys, func(c chosenKey) bool { return strings.EqualFold(c.KID, k.KID) })
			return len(f.Keys) != n
		})
		return fmt.Sprintf("\"%s\" deleted.", oneLine(k.Label))
	})
}

// run does a HEM action of the keys flow in the background (the password
// typed, else the session's or the phone), then on the Fyne thread done,
// whose message the keys list shows. A login the HEM wants first goes
// through Sign in.
func (u *ui) run(pass []byte, busy string, act func(context.Context, *keySession) error, done func() string) {
	ks := u.ks
	if len(pass) > 0 {
		ks.pass = pass
	}
	u.pass.SetText("")
	u.busy, u.message = true, busy
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		err := act(ctx, ks)
		fyne.Do(func() {
			if u.ks != ks {
				return
			}
			u.busy = false
			if err != nil {
				u.say("Not done: " + keysError(err))
				return
			}
			msg := done()
			u.target = nil
			u.page, u.message = pageKeys, msg
			u.renderWindow()
		})
	}()
}

// chosenChanged applies change to chosen.toml and, when it changed
// something, has the agent reload it.
func (u *ui) chosenChanged(change func(*chosenFile) bool) {
	s, _, _ := u.snapshot()
	if s.Chosen == "" {
		return
	}
	f, err := readChosen(s.Chosen)
	if err != nil || !change(&f) {
		return
	}
	if err := saveChosen(s.Chosen, f); err != nil {
		log.Printf("hem-ssh-agent-gui: writing %s: %v", s.Chosen, err)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := ask(ctx, u.control, Request{Op: "reload"}); err != nil {
			log.Printf("hem-ssh-agent-gui: reload after a key change: %v", err)
		}
	}()
}
