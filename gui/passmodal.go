package main

// The password in a modal (owner, 2026-12-30): New SSH key, Edit and Delete
// show the key alone; the HEM password is asked for once Approve by password
// is pressed.

import (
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
		u.askPassword(name, act)
	default:
		act(nil)
	}
}

// askPassword: the modal; then gets the password typed. Cancel: nothing.
func (u *ui) askPassword(name string, then func(pass []byte)) {
	if u.win == nil || u.passOK != nil {
		return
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
		container.NewHBox(layout.NewSpacer(), widget.NewButton("Cancel", done), ok, layout.NewSpacer()))), u.win.Canvas())
	pop.Show()
	u.win.Canvas().Focus(u.pass)
}
