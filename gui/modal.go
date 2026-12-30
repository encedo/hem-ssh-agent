package main

// The look of the modals (owner, 2026-12-30: as Encedo Bridge's): an icon, a
// centred title, what it says, and the buttons side by side over the whole
// width, Cancel first.

import (
	_ "embed"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

//go:embed phone.svg
var phoneSVG []byte

var phoneIcon = fyne.NewStaticResource("phone.svg", phoneSVG)

// The inside of a modal: its width, and the margin around what it holds.
const (
	modalWidth  = 300
	modalMargin = 20
)

func (u *ui) modal(icon fyne.Resource, title string, body []fyne.CanvasObject, buttons ...fyne.CanvasObject) *widget.PopUp {
	space := func(w, h float32) fyne.CanvasObject {
		r := canvas.NewRectangle(color.Transparent)
		r.SetMinSize(fyne.NewSize(w, h))
		return r
	}
	picture := canvas.NewImageFromResource(theme.NewPrimaryThemedResource(icon))
	picture.FillMode = canvas.ImageFillContain
	picture.SetMinSize(fyne.NewSquareSize(40))
	rows := append([]fyne.CanvasObject{space(modalWidth, 0), picture, centred(heading(title))}, body...)
	rows = append(rows, space(0, 8), container.NewGridWithColumns(len(buttons), buttons...))
	return widget.NewModalPopUp(container.New(
		layout.NewCustomPaddedLayout(modalMargin, modalMargin, modalMargin, modalMargin),
		container.NewVBox(rows...)), u.win.Canvas())
}

func centred(l *widget.Label) *widget.Label {
	l.Alignment = fyne.TextAlignCenter
	return l
}
