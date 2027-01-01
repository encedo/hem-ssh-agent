package main

import (
	_ "embed"
	"net/url"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"
)

// trayKeySVG: the key alone. The application's icon does not do here: a modal
// paints its icon in one colour.
//
//go:embed tray-key.svg
var trayKeySVG []byte

var keyIcon = fyne.NewStaticResource("tray-key.svg", trayKeySVG)

// about says what this program is: its version, the commit it was built from
// and who makes it (as Encedo Bridge's; owner, 2026-12-31).
func (u *ui) about() {
	number, commit, _ := strings.Cut(version, "+") // the builds stamp <version>+<commit>
	if commit == "" {
		commit = "unknown"
	}
	web := func(text, host, path string) fyne.CanvasObject {
		return widget.NewHyperlinkWithStyle(text, &url.URL{Scheme: "https", Host: host, Path: path}, fyne.TextAlignCenter, fyne.TextStyle{})
	}
	body := []fyne.CanvasObject{centred(widget.NewLabel("Version " + number))}
	if l := u.newerLink(fyne.TextAlignCenter); l != nil {
		body = append(body, l)
	}
	body = append(body,
		web("Commit "+commit, "github.com", "/encedo/hem-ssh-agent"), // the project (owner, 2026-12-31)
		centred(widget.NewLabel("RKV sp. z o.o.")),
		web("rkv.pl", "rkv.pl", ""))
	var pop *widget.PopUp
	pop = u.modal(keyIcon, windowTitle, body, widget.NewButton("Close", func() { pop.Hide() }))
	pop.Show()
}
