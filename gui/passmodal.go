package main

// The HEM password is typed in one place, a modal over the page that needs it
// (owner, 2026-12-30 and 2027-01-02: no page has a password field). With a
// phone paired the phone is asked first and Use password in its wait
// opens the modal; it says what the password is for and which HEM gets it.

import (
	"context"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// keyButtons: the footer of a page that changes a key in the HEM: Cancel and
// one Approve (owner, 2026-12-30), see approveKey.
func (u *ui) keyButtons(imp widget.Importance, cancel func(), fits func() bool, act func(pass []byte)) fyne.CanvasObject {
	b := primary("Approve", func() { u.approveKey(fits, act) })
	b.Importance = imp
	if u.busy {
		b.Disable()
	}
	return u.buttons(nil, widget.NewButton("Cancel", cancel), b)
}

// passNeeded: no password typed in this keys flow yet, and one may be used.
func (u *ui) passNeeded(s Status) bool {
	return u.ks != nil && len(u.ks.pass) == 0 && passwordAllowed(s)
}

// approveKey runs act once the page's fields fit. With a phone paired the
// phone is asked (the wait offers Use password), else the password in its
// modal. act gets that password; nil: the session's, or the phone.
func (u *ui) approveKey(fits func() bool, act func(pass []byte)) {
	s, _, _ := u.snapshot()
	switch {
	case u.busy || !fits():
	case u.passNeeded(s) && !(u.ks.phone && u.phonePaired(u.ksAddr)):
		u.askPassword("Approve", u.passWhy(), u.ksAddr, act, func() {})
	default:
		act(nil)
	}
}

// passWhy: what the keys flow wants the password for, by its page.
func (u *ui) passWhy() string {
	switch u.page {
	case pageNewKey:
		return "To make the key"
	case pageEditKey:
		return "To save the changes"
	case pageDeleteKey:
		return "To delete the key"
	}
	if u.hemKeys == nil {
		return "To list the SSH keys"
	}
	return "To read the public keys"
}

// keysPassword: the keys flow needs the password - the modal over its page,
// with msg (why again) on it; then retry, or cancelled.
func (u *ui) keysPassword(msg string, retry, cancelled func()) {
	ks := u.ks
	u.say(msg)
	u.askPassword("Approve", u.passWhy(), u.ksAddr, func(pass []byte) {
		if u.ks != ks { // closed meanwhile
			clear(pass)
			return
		}
		ks.pass = pass
		retry()
	}, func() {
		if u.ks == ks {
			cancelled()
		}
	})
}

// askPassword: the modal, saying why and for the HEM at url; then gets the password typed, cancelled runs on
// Cancel. The returned func closes it; nil: not opened (one is open).
func (u *ui) askPassword(name, why, url string, then func(pass []byte), cancelled func()) func() {
	if u.win == nil || u.passOK != nil {
		return nil
	}
	u.pass.SetText("")
	var pop *widget.PopUp
	done := func() {
		u.passOK, u.passHide, u.passCancel, u.unlocking = nil, nil, nil, false
		u.pass.SetText("")
		pop.Hide()
	}
	u.passHide, u.passCancel = done, func() { done(); cancelled() }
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
	what, where := centred(widget.NewLabel(why)), centred(widget.NewLabel(host(url)))
	where.Importance, where.Truncation = widget.LowImportance, fyne.TextTruncateEllipsis
	pop = u.modal(theme.LoginIcon(), "HEM password", []fyne.CanvasObject{what, where, u.pass}, widget.NewButton("Cancel", u.passCancel), ok)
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
				hide = u.askPassword("Approve", u.passWhy(), u.ksAddr, func(pass []byte) {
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
