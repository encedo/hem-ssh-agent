package main

// The password in a modal (owner, 2026-12-30): New SSH key, Edit and Delete
// show the key alone; the HEM password is asked for once Approve by password
// is pressed.

import (
	"context"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"
)

// keyButtons: the footer of a page that changes a key in the HEM. act gets
// the password (nil: the session's, or the phone); fits runs before anything
// is asked. With a paired phone both ways are offered, else one button named
// single.
func (u *ui) keyButtons(s Status, imp widget.Importance, cancel func(), single string, fits func() bool, act func(pass []byte)) fyne.CanvasObject {
	bs := []fyne.CanvasObject{widget.NewButton("Cancel", cancel)}
	add := func(name string, f func()) {
		b := primary(name, f)
		b.Importance = imp
		if u.busy {
			b.Disable()
		}
		bs = append(bs, b)
	}
	byPass := func() { u.approveKey(single, fits, act) }
	if u.passNeeded(s) && u.ks.phone && u.phonePaired(u.ksAddr) {
		add("Approve by password", byPass)
		add("Approve by phone", func() {
			if fits() {
				act(nil)
			}
		})
	} else {
		add(single, byPass)
	}
	return u.buttons(nil, bs...)
}

// passNeeded: no password typed in this keys flow yet, and one may be used.
func (u *ui) passNeeded(s Status) bool {
	return u.ks != nil && len(u.ks.pass) == 0 && passwordAllowed(s)
}

// approveKey runs act, with the password from the modal when one is needed.
func (u *ui) approveKey(name string, fits func() bool, act func(pass []byte)) {
	s, _, _ := u.snapshot()
	switch {
	case u.busy || !fits():
	case u.passNeeded(s):
		u.askPassword(name, act, func() {})
	default:
		act(nil)
	}
}

// askPassword: the modal; then gets the password typed, cancelled runs on
// Cancel. The returned func closes it; nil: not opened (one is open).
func (u *ui) askPassword(name string, then func(pass []byte), cancelled func()) func() {
	if u.win == nil || u.passOK != nil {
		return nil
	}
	u.pass.SetText("")
	var pop *widget.PopUp
	done := func() {
		u.passOK = nil
		u.pass.SetText("")
		pop.Hide()
	}
	ok := primary(name, func() { u.passOK() })
	ok.Disable()
	u.pass.OnChanged = func(t string) { enable(ok, t != "") }
	u.passOK = func() {
		if u.pass.Text == "" {
			return
		}
		pass := []byte(u.pass.Text)
		done()
		then(pass)
	}
	wide := canvas.NewRectangle(color.Transparent)
	wide.SetMinSize(fyne.NewSize(320, 0))
	h := heading("HEM password")
	h.Alignment = fyne.TextAlignCenter
	pop = widget.NewModalPopUp(container.NewPadded(container.NewVBox(wide, h, u.pass,
		container.NewHBox(layout.NewSpacer(), widget.NewButton("Cancel", func() { done(); cancelled() }), ok, layout.NewSpacer()))), u.win.Canvas())
	pop.Show()
	u.win.Canvas().Focus(u.pass)
	return done
}

// windowAskPass: the hook of keySession.byPhone - the modal after Use
// password in the phone wait. Called off the Fyne thread.
func (u *ui) windowAskPass(ks *keySession) func(context.Context) bool {
	return func(ctx context.Context) bool {
		typed := make(chan bool, 1)
		var hide func()
		fyne.Do(func() {
			if u.ks == ks {
				hide = u.askPassword("Approve", func(pass []byte) {
					if u.ks == ks { // else the window was closed meanwhile
						ks.pass = pass
					}
					typed <- u.ks == ks
				}, func() { typed <- false })
			}
			if hide == nil {
				typed <- false
			}
		})
		select {
		case ok := <-typed:
			return ok
		case <-ctx.Done():
			fyne.Do(func() {
				if len(typed) == 0 && hide != nil {
					hide()
				}
			})
			return false
		}
	}
}
