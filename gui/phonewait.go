package main

// The phone wait (owner, 2026-12-16): while the phone is asked, a modal over
// the window with the phone's name, the time left, Cancel and Use password (where
// the password is allowed); it closes by itself when the answer comes. Two waits show it: the window's own (keys flow: search, read,
// make - keySession.token) and the agent's (a sign or Unlock -
// the snapshot's pending, Cancel = Lock).

import (
	"errors"
	"fmt"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"
)

// phoneTimeout: how long the window asks the phone (AuthRemoteScopes).
const phoneTimeout = 90 * time.Second

// keysTimeout: one action of the keys flow, with the phone asked and then the
// password typed.
const keysTimeout = 4 * time.Minute

// errCancelled: the person cancelled the phone wait.
var errCancelled = errors.New("cancelled")

// phoneWait: one modal on the screen.
type phoneWait struct {
	pop  *widget.PopUp
	stop chan struct{}
}

// showPhoneWait opens the modal for the HEM at url (until zero: no count) with extra buttons
// after Cancel; close it with hidePhoneWait. Call on the Fyne thread.
func (u *ui) showPhoneWait(url string, until time.Time, cancel func(), extra ...fyne.CanvasObject) *phoneWait {
	if u.win == nil {
		return nil
	}
	w := &phoneWait{stop: make(chan struct{})}
	which, left := centred(widget.NewLabel("")), centred(widget.NewLabel(""))
	which.Truncation = fyne.TextTruncateEllipsis
	left.Importance = widget.LowImportance
	tick := func() {
		// The phone's name may come later than the modal (askPhones).
		name := ""
		if u.phonesAddr == url {
			name = u.phoneNames
		}
		which.SetText(name)
		show(which, name != "")
		if !until.IsZero() {
			d := max(time.Until(until).Round(time.Second), 0)
			left.SetText(fmt.Sprintf("%d:%02d left", int(d.Minutes()), int(d.Seconds())%60))
		}
	}
	u.askPhones(url)
	tick()
	show(left, !until.IsZero())
	cancelBtn := widget.NewButton("Cancel", func() {
		cancel()
		u.hidePhoneWait(w)
	})
	w.pop = u.modal(phoneIcon, "Approve on your phone", []fyne.CanvasObject{which, left},
		append([]fyne.CanvasObject{cancelBtn}, extra...)...)
	w.pop.Show()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-t.C:
				fyne.Do(tick)
			}
		}
	}()
	return w
}

func show(o fyne.CanvasObject, on bool) {
	if on {
		o.Show()
	} else {
		o.Hide()
	}
}

// hidePhoneWait closes the modal (again: nothing). Call on the Fyne thread.
func (u *ui) hidePhoneWait(w *phoneWait) {
	if w == nil || w.pop == nil {
		return
	}
	w.pop.Hide()
	w.pop = nil
	close(w.stop)
	if u.agentWait == w {
		u.agentWait = nil
	}
}

// windowPhoneWait: the hook of keySession.token - the modal for the
// window's own phone wait; the returned func closes it. Called off the Fyne
// thread.
func (u *ui) windowPhoneWait(cancel, usePass func()) func() {
	var w *phoneWait
	until := time.Now().Add(phoneTimeout)
	fyne.Do(func() {
		var extra []fyne.CanvasObject
		if s, _, _ := u.snapshot(); passwordAllowed(s) {
			extra = append(extra, widget.NewButton("Use password", func() {
				usePass()
				u.hidePhoneWait(w)
			}))
		}
		w = u.showPhoneWait(u.ksAddr, until, cancel, extra...)
	})
	return func() { fyne.Do(func() { u.hidePhoneWait(w) }) }
}

// syncAgentWait: the modal while the agent asks the phone - opened when the
// snapshot says so, closed when it no longer does. Cancel locks (the wait
// ends unsigned); with the password allowed, Use password stops asking the
// phone.
func (u *ui) syncAgentWait(s Status, seen bool) {
	asking := seen && s.State == "waiting" && s.Pending != nil && !s.Pending.Password &&
		s.Pending.Since != u.waitDismissed // closed by the person: not again for this wait
	switch {
	case asking && u.agentWait == nil:
		since := s.Pending.Since
		var until time.Time
		if s.Pending.Until > 0 {
			until = time.Unix(s.Pending.Until, 0)
		}
		var extra []fyne.CanvasObject
		if s.Auth == "remote+password" {
			extra = append(extra, widget.NewButton("Use password", func() {
				u.waitDismissed = since
				u.hidePhoneWait(u.agentWait)
				u.onUsePassword()
			}))
		}
		u.agentWait = u.showPhoneWait(s.URL, until, func() { u.waitDismissed = since; u.onLock() }, extra...)
	case !asking && u.agentWait != nil:
		u.hidePhoneWait(u.agentWait)
	}
}
